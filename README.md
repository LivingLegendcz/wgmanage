# wgmanage

WireGuard management tool — single binary, no database, no Docker. Runs as a systemd daemon on a headless Linux server.

## Co to dělá

- Generuje WireGuard klíče pro nové uživatele (automatické přidělení IP)
- Spravuje peery: přidat / zakázat / smazat / editovat / rotovat klíče
- Distribuuje konfiguraci uživatelům: **QR kód v terminálu**, **jednorázový HTTPS odkaz**, **email (SMTP)**, **Threema**
- Web UI admin dashboard — přihlášení přes API klíč, bez registrace
- HTTPS s automatickým Let's Encrypt certifikátem (ACME) nebo detekce veřejné IP
- Import existujících peerů z běžícího WireGuard (včetně privátních klíčů z client .conf souborů)
- Degraded mode — web UI funguje i když WireGuard interface není dostupný
- Po restartu automaticky reconciluje stav kernelu s `peers.yaml`

## Architektura

```
/var/lib/wgmanage/
  peers.yaml            # deklarativní stav peerů (644, git-friendly, bez privátních klíčů)
  peers-secrets.yaml    # privátní klíče šifrované AES-256-GCM (600)
  tokens.yaml           # jednorázové tokeny — jen SHA-256 hash, ne samotný odkaz (600)
  certs/                # Let's Encrypt certifikáty (certmagic) nebo self-signed certifikát
```

**Žádná databáze.** `peers.yaml` je source of truth. Ruční editace souboru automaticky spustí reconcile přes fsnotify.

```
┌──────────────────────────────────────────────────┐
│ SERVER                                            │
│  wg-quick@wg0  ←── /etc/wireguard/wg0.conf       │
│  wgmanage      ←── peers.yaml + peers-secrets    │
│    │                                              │
│    ├── HTTP API  :443 (jen přes VPN tunel)        │
│    ├── /claim/:token  (listen_public, HMAC)       │
│    ├── wgctrl (netlink, bez subprocess)           │
│    └── certmagic (Let's Encrypt)                  │
│                                                   │
│  UDP :51820  ──  WireGuard data plane             │
└──────────────────────────────────────────────────┘
```

## Instalace

```bash
# 1. Závislosti
sudo apt install wireguard wireguard-tools golang-go

# 2. Build
git clone https://github.com/LivingLegendcz/wgmanage && cd wgmanage
make build

# 3. Instalace
sudo make install
# → /usr/local/bin/wgmanage
# → /etc/wgmanage/config.toml  (z config.example.toml)
# → /var/lib/wgmanage/
# → /etc/systemd/system/wgmanage.service

# 4. Konfigurace
sudo wgmanage apikey generate-secret   # → master_secret do config.toml
sudo wgmanage apikey generate          # → api_key do config.toml
sudo nano /etc/wgmanage/config.toml

# 5. Spuštění
sudo systemctl enable --now wg-quick@wg0
sudo systemctl enable --now wgmanage
```

## Konfigurace

```toml
# /etc/wgmanage/config.toml

[server]
domain        = "vpn.example.com"   # doménové jméno pro Let's Encrypt
                                    # pokud není, použije se public_ip nebo auto-detekce
# public_ip   = "1.2.3.4"          # explicitní veřejná IP (volitelné)
acme_email    = "admin@example.com"
listen_http   = ":80"               # ACME challenge + redirect na HTTPS
listen_https  = "10.10.0.1:443"     # admin UI + API, bind jen na WG IP — nedostupné z internetu
listen_public = "203.0.113.10:443"  # jen /claim/* pro nové uživatele bez VPN (veřejná IP serveru)
# insecure_http = false             # true = bez domény čisté HTTP (jen pro vývoj!)
data_dir      = "/var/lib/wgmanage"
master_secret = "hex64..."          # wgmanage apikey generate-secret  (POVINNÉ)

[auth]
api_key = "hex64..."                # wgmanage apikey generate  (POVINNÉ)
# allowed_admin_cidrs = ["1.2.3.4/32"]  # volitelné IP omezení

[wireguard]
config_dir        = "/etc/wireguard"
monitor_interval  = "30s"
default_token_ttl = "24h"           # 1h–720h, použije se i pro e-mail a Threemu
nat_interface     = "eth0"          # MASQUERADE v NOVĚ vytvořeném wg0.conf (prázdné = bez NAT)

[smtp]
# Gmail: získej App password na myaccount.google.com/apppasswords (vyžaduje 2FA)
host     = "smtp.gmail.com"
port     = 587
user     = "tvuj@gmail.com"
password = "xxxx xxxx xxxx xxxx"
from     = "WireGuard VPN <tvuj@gmail.com>"
starttls = true    # TLS je vždy povinné (port 465 = implicitní TLS); bez TLS jen relay na localhostu
attach_config = false  # true = přiložit .conf a QR (obsahují privátní klíč) — výchozí je jen odkaz

[threema]
# Threema Gateway: registrace na gateway.threema.ch
gateway_id = "*MYGATE1"   # začíná *
api_secret  = "..."

[log]
level  = "info"   # debug | info | warn | error
format = "json"   # json | text (text je čitelnější při vývoji)
```

### Určení veřejné adresy serveru

Adresa se použije v claim URL a jako WireGuard endpoint v klientských konfiguracích.

| Konfigurace | Výsledek |
|---|---|
| `domain = "vpn.example.com"` | `https://vpn.example.com/claim/...` (Let's Encrypt) |
| `public_ip = "1.2.3.4"` | `https://1.2.3.4[:PORT]/claim/...` (self-signed certifikát, otisk je v logu) |
| Nic nenastaveno | Auto-detekce přes api.ipify.org při startu (paralelní, timeout 4s) |

Port v odkazu se bere z `listen_public`, pokud je nastavené, jinak z `listen_https`.
Bez domény server používá self-signed certifikát uložený v `data_dir/certs/` (stabilní otisk napříč restarty);
čisté HTTP jen s `insecure_http = true`.

### Veřejné claim odkazy (`listen_public`)

`listen_https` typicky poslouchá jen na VPN adrese, takže nový uživatel bez VPN by svůj odkaz neotevřel.
`listen_public` spustí druhý listener, který obsluhuje **jen** `/claim/*` a `/healthz` – admin API ani web UI
na něm nejsou. Na Linuxu nejde současně bindovat `:443` a `10.10.0.1:443`, proto použij konkrétní veřejnou IP
(`"203.0.113.10:443"`) nebo jiný port (`":8443"`).

Při startu wgmanage automaticky opraví placeholder endpointy v `peers.yaml` (nastavené při importu) na reálnou adresu.

## Instalace na server s existujícím WireGuard

Pokud WireGuard již běží s existujícími peery, wgmanage je při **prvním spuštění** automaticky importuje — žádná ruční konfigurace není potřeba:

```
1. Detekuje prázdný peers.yaml
2. Načte server privátní klíč z kernelu → uloží šifrovaně do peers-secrets.yaml
3. Načte subnet, DNS z /etc/wireguard/wg0.conf
4. Prohledá /etc/wireguard/ a /etc/wireguard/clients/ pro client .conf soubory
5. Pokud najde client.conf s privátním klíčem → plný import (lze okamžitě vydat konfigurace)
6. Ostatní peeři → import bez klíče (viditelní a monitorovaní, klíč nelze zpětně získat)
```

Ruční import / refresh:
```bash
wgmanage import [--endpoint vpn.example.com:51820]
```

Přejmenování importovaných peerů:
```bash
wgmanage peer patch --peer <uuid> --interface wg0 --name "martin-laptop"
```

## CLI

```bash
# Správa peerů
wgmanage peer list    [--interface wg0]
wgmanage peer add     --name "martin-laptop" --interface wg0 [--notes "..."]
wgmanage peer patch   --peer <uuid> --interface wg0 --name "nové jméno"
wgmanage peer disable --peer <uuid> --interface wg0
wgmanage peer enable  --peer <uuid> --interface wg0
wgmanage peer delete  --peer <uuid> --interface wg0

# Distribuce konfigurace
wgmanage qr           --peer <uuid> --interface wg0   # QR kód v terminálu (ASCII)
wgmanage token create --peer <uuid> --ttl 24          # jednorázový HTTPS odkaz
wgmanage send email   --peer <uuid> --to user@example.com

# Import z běžícího WireGuard
wgmanage import [--endpoint vpn.example.com:51820]

# Audit log
wgmanage audit tail [-n 50] [--json]                # poslední změny (kdo, odkud, co)
wgmanage audit verify [--file zaloha/audit.jsonl]   # ověří neporušenost hash řetězce

# Záloha a klíče
wgmanage backup --out backup-$(date +%Y%m%d).zip
wgmanage apikey generate         # nový API klíč pro web UI / REST API
wgmanage apikey generate-secret  # nový master_secret pro šifrování klíčů
```

## REST API

Všechny admin endpointy vyžadují: `Authorization: Bearer <api_key>`

```
# Interfaces
GET    /api/v1/interfaces
POST   /api/v1/interfaces
GET    /api/v1/interfaces/{iface}
GET    /api/v1/interfaces/{iface}/status           # live stats z kernelu

# Peers
GET    /api/v1/interfaces/{iface}/peers
POST   /api/v1/interfaces/{iface}/peers            # přidat (auto IP, auto klíče; s "public_key" = vlastní klíč klienta)
GET    /api/v1/interfaces/{iface}/peers/{id}
PATCH  /api/v1/interfaces/{iface}/peers/{id}       # name, notes, expires_at, enabled
DELETE /api/v1/interfaces/{iface}/peers/{id}
POST   /api/v1/interfaces/{iface}/peers/{id}/enable
POST   /api/v1/interfaces/{iface}/peers/{id}/disable
POST   /api/v1/interfaces/{iface}/peers/{id}/rotate-keys  # nový klíčový pár
GET    /api/v1/interfaces/{iface}/peers/{id}/config       # stáhnout .conf (admin)

# Distribuce
POST   /api/v1/interfaces/{iface}/peers/{id}/send/email    # odeslat emailem
POST   /api/v1/interfaces/{iface}/peers/{id}/send/threema  # odeslat přes Threema
POST   /api/v1/interfaces/{iface}/peers/{id}/tokens        # vygenerovat claim token
GET    /api/v1/interfaces/{iface}/peers/{id}/tokens
DELETE /api/v1/tokens/{id}                                 # revokovat token (ID z create/list)

# Systém
GET    /api/v1/audit?limit=200   # audit log (nejnovější první) + výsledek ověření řetězce
GET    /api/v1/backup    # ZIP záloha (peers.yaml + peers-secrets.yaml + audit.jsonl)
GET    /healthz          # liveness check (bez auth)
```

Veřejné endpointy (bez auth, HMAC-chráněné tokeny, rate-limited):
```
GET  /claim/{token}           # potvrzovací stránka (bez tajných dat, náhledy odkazů token nespálí)
POST /claim/{token}/pubkey    # klíče z prohlížeče: přijme jen veřejný klíč, spálí token, vrátí konfiguraci bez privátního klíče
POST /claim/{token}           # záložní cesta: spálí token a vrátí QR kód + konfiguraci se serverovým klíčem
GET  /claim/{token}/download  # přímé stažení .conf pro skripty (jednorázové — token se zneplatní)
```

## Web UI

Přístupný na `https://10.10.0.1` (přes VPN tunel). Přihlášení přes API klíč — uloží se do `sessionStorage` (platí do zavření karty).

| Funkce | Popis |
|---|---|
| Tabulka peerů | Live status online/offline, platnost, RX/TX, indikátor klíče 🔑/⚠ |
| Přidat peera | Jméno, poznámka, platnost (checkbox neomezeně) |
| Editovat peera | Přejmenovat, upravit poznámku, změnit platnost, rotovat klíče |
| 🔗 Odkaz | Jednorázový HTTPS claim link (24h) — klíče si uživatel vygeneruje v prohlížeči, pak naskenuje QR nebo stáhne `.conf` |
| Audit log | Záložka se všemi změnami a stavem hash řetězce |
| 📧 Email | Odeslat claim link na e-mail (`.conf` + QR jen s `attach_config = true`) |
| 🔒 Threema | Odeslat claim link na Threema ID uživatele |
| Zakázat / Smazat | Okamžité odpojení z kernelu, nevratné smazání klíčů |
| Záloha | Stáhnout ZIP se všemi daty |

## Bezpečnost

### Klíče generované v prohlížeči

Claim stránka vygeneruje pár klíčů X25519 přímo v prohlížeči uživatele (WebCrypto, se záložní implementací v JS). Na server odejde jen veřejný klíč; server k němu vytvoří nový preshared klíč a vrátí konfiguraci se zástupným textem místo privátního klíče. Prohlížeč si ji doplní, vykreslí QR kód a nabídne soubor ke stažení. Server privátní klíč nikdy nevidí, v `peers-secrets.yaml` zůstane jen PSK a peer je v UI označen 🔐 *klíč u klienta*. Únik serveru tak neznamená únik klíčů klientů.

Takové peery nejde poslat e-mailem/Threemou s přiloženou konfigurací (server ji neumí sestavit); nový odkaz ale funguje vždy a uživatel si při něm vytvoří nové klíče. Pro automatizaci lze peera přidat rovnou s vlastním veřejným klíčem (`POST …/peers` s `"public_key"`). Pokud server privátní klíč má (peeři vytvoření dřív), nabízí claim stránka i původní cestu jako záložní.

### Audit log

Každá změna přes API, CLI i claim odkaz (vytvoření, úprava, zapnutí/vypnutí, smazání, rotace klíčů, export konfigurace, odeslání, vytvoření/revokace odkazu, záloha, neúspěšné přihlášení) se zapíše do `data_dir/audit.jsonl`: kdo (`api-key`, `cli:<uživatel>`, `claim-link`), odkud (IP, request ID), co a s jakým výsledkem. Do logu se nikdy nedostanou klíče, tokeny ani konfigurace. Každý záznam obsahuje HMAC‑SHA256 (klíč odvozený z `master_secret`) navázaný na předchozí záznam, takže změna, smazání nebo přeházení záznamů se pozná (`wgmanage audit verify`, záložka v UI). Záznamy jdou zároveň do journald (`journalctl -u wgmanage | grep audit`).

| Vrstva | Mechanismus |
|---|---|
| Privátní klíče | AES-256-GCM šifrování, klíč z HKDF(master_secret), plaintext pouze v RAM |
| API auth | Bearer token, `subtle.ConstantTimeCompare` (ochrana proti timing útokům) |
| Síťová izolace | Management UI binduje na VPN IP (10.10.0.1), nedostupné z internetu |
| IP allowlist | Volitelné CIDR omezení přístupu k admin API |
| Claim tokeny | HMAC-SHA256 + nonce, jednorázové (QR i soubor jen v jedné POST odpovědi), TTL 1h–30 dní, na disku jen SHA-256 hash, v logu maskované |
| Konfigurace WG | Validace jména interface, DNS, endpointu i jména peera; hodnoty s novým řádkem, `#` nebo `[` se do configu nikdy nezapíšou |
| Existující wg0.conf | Sekce `[Interface]` (vlastní PostUp, MTU, adresa) se zachovává, přegenerují se jen `[Peer]` |
| HTTP server | Timeouty (slowloris), limit těla 64 KB, graceful shutdown na SIGTERM, `X-Forwarded-For` se ignoruje |
| Soubory | Atomic write (tmp+rename, crash-safe), `peers-secrets.yaml` perm 600 |
| In-process safety | `sync.Mutex` + flock — concurrent requests nemohou dostat stejnou IP |
| Rotace klíčů | `rotate-keys` ověří peera předem, při chybě vrátí původní klíč |
| systemd | `CAP_NET_ADMIN` (ne root), `ProtectSystem=strict`, `NoNewPrivileges=true`, seccomp `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, `MemoryDenyWriteExecute`, `Protect*` (ověř `systemd-analyze security wgmanage`) |
| Web UI / claim | CSP bez `unsafe-inline` (`script-src 'self'; style-src 'self'`), žádné inline skripty, styly ani `onclick` |
| CI | GitHub Actions: build, `go vet`, testy s `-race`, gofmt, staticcheck, govulncheck (i týdně), kontrola systemd unitu; Dependabot |
| Rate limiting | 200 req/min (admin), 20 req/min (/claim), auto-GC paměti |
| Validace vstupu | Název: max 64 znaků; subnet: CIDR max /16; endpoint: hostname/IP + port; DNS: seznam IP |
| Konfigurace | `api_key` a `master_secret` povinné (min. 32 znaků), chybějící soubor = chyba |
| Detekce IP | `net.ParseIP()` validace odpovědí z externích služeb |

## Jak to funguje po restartu

```
1. systemd spustí wg-quick@wg0
   → načte /etc/wireguard/wg0.conf → WireGuard tunel je up

2. systemd spustí wgmanage (After=wg-quick@wg0)
   → detekuje veřejnou IP (paralelně, max 4s timeout)
   → opraví placeholder endpointy v peers.yaml na reálnou adresu
   → auto-import pokud peers.yaml prázdný (viz sekce výše)
   → načte peers.yaml, dohledá privátní klíče v peers-secrets.yaml
   → wgctrl: porovná deklarovaný stav s kernelem → reconcile
   → aktualizuje [Peer] sekce v /etc/wireguard/wg0.conf ([Interface] zůstává beze změny)
   → spustí fsnotify watcher na data_dir/peers.yaml (ruční editace = auto-reconcile do 500ms)
   → spustí HTTP server + monitoring goroutinu (každých 30s: stats, kontrola expirace)

3. Pokud wgctrl není dostupný (chybí CAP_NET_ADMIN nebo interface down)
   → degraded mode: server nastartuje, web UI funguje, WG sync pozastavena
   → při příštím reconcile (restart nebo file change) se kernel dohání
```

## Vývoj a testování

```bash
# Build + testy
make build
make test   # unit + integration + robot testy

# Lokální server bez WG kernelu (degraded mode)
mkdir -p /tmp/wgtest
./build/wgmanage apikey generate-secret
./build/wgmanage apikey generate

cat > /tmp/wgtest/config.toml << 'EOF'
[server]
listen_https  = "127.0.0.1:18443"
insecure_http = true
data_dir      = "/tmp/wgtest"
master_secret = "<z generate-secret>"
[auth]
api_key = "<z generate>"
[wireguard]
config_dir = "/tmp/wgtest"
[log]
level = "info"
format = "text"
EOF

./build/wgmanage serve --config /tmp/wgtest/config.toml
# Web UI: http://127.0.0.1:18443/
# API klíč: hodnota z generate výše
```

## Struktura projektu

```
cmd/wgmanage/main.go        Cobra CLI — serve, peer, token, qr, send, import, backup, apikey
internal/
  config/
    config.go               TOML konfigurace (Server, Auth, WG, SMTP, Threema, Log)
    publicip.go             Auto-detekce veřejné IP (paralelní, net.ParseIP validace)
  model/
    types.go                Sdílené typy s JSON+YAML tagy (Peer, Token, Interface, Secret)
  store/
    peers.go                YAML CRUD + sync.Mutex + flock + atomic write + SaveBatch
    secrets.go              AES-256-GCM šifrování privátních klíčů, atomic write
    tokens.go               Jednorázové tokeny, atomický Claim(), purge
  wg/
    iface.go                ManagerIface + degradedManager (no-op pro offline mode)
    manager.go              wgctrl wrapper (AddPeer, RemovePeer, Stats, DevicePublicKey)
    keygen.go               wgtypes.GenerateKey() — keypair + preshared key
    confgen.go              Renderování client .conf a server wg0.conf
    ippool.go               NextFreeIP — iterace subnetu s loopback checkem
    reconciler.go           Diff peers.yaml vs wgctrl kernel state → apply
    watcher.go              fsnotify + time.Timer debounce (500ms)
    monitor.go              Background goroutina: stats poll, expiry enforcement
    importer.go             Import z běžícího WG: kernel + client .conf soubory
  api/
    router.go               chi router, middleware stack, NewServer
    auth.go                 BearerAuth (constant-time), IPAllowlist, RateLimit (s GC)
    peers.go                Peer CRUD + RotateKeys (secrets-first order)
    tokens.go               Token generování, HMAC verifikace, claim stránka
    interfaces.go           Interface CRUD + validace CIDR/endpoint
    send.go                 SendEmail + SendThreema (shared buildMsg helper)
    export.go               ZIP backup handler
    webui.go                Embedded web UI handler
  notify/
    notifier.go             Notifier interface + Dispatcher
    qr.go                   PNG + ASCII terminal QR
    email.go                SMTP backend (go-mail)
    threema.go              Threema Gateway simple API
  tls/
    acme.go                 certmagic HTTPS setup + HTTP redirect/challenge
  web/
    static/index.html       Embedded HTMX admin dashboard
```

## Závislosti

| Balíček | Účel |
|---|---|
| `golang.zx2c4.com/wireguard/wgctrl` | Přímé ovládání WG kernelu přes netlink |
| `github.com/caddyserver/certmagic` | Let's Encrypt / ACME automatická správa certifikátů |
| `github.com/go-chi/chi/v5` | HTTP router |
| `github.com/gofrs/flock` | Cross-process file locking (flock syscall) |
| `gopkg.in/yaml.v3` | YAML storage |
| `github.com/fsnotify/fsnotify` | Sledování změn peers.yaml |
| `github.com/skip2/go-qrcode` | Generování QR kódů (PNG + ASCII) |
| `github.com/wneessen/go-mail` | SMTP email s STARTTLS |
| `github.com/spf13/cobra` | CLI framework |
| `golang.org/x/crypto` | HKDF pro derivaci šifrovacích klíčů |
| `github.com/google/uuid` | UUID generování pro peer ID |
| `github.com/BurntSushi/toml` | TOML parsing konfigurace |
