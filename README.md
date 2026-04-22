# wgmanage

WireGuard management tool — single binary, no database, no Docker. Runs as a systemd daemon on a headless Linux server.

## Co to dělá

- Generuje WireGuard klíče pro nové uživatele (automatické přidělení IP)
- Spravuje peery: přidat / zakázat / smazat / editovat / rotovat klíče
- Web UI admin dashboard s přihlášením přes API klíč
- HTTPS s automatickým Let's Encrypt certifikátem (ACME)
- Import existujících peerů z běžícího WireGuard (včetně privátních klíčů z client .conf souborů)
- Degraded mode — web UI funguje i když WireGuard interface není dostupný
- Po restartu automaticky reconciluje stav kernelu s `peers.yaml`

## Architektura

```
/var/lib/wgmanage/
  peers.yaml            # deklarativní stav peerů (644, git-friendly, bez privátních klíčů)
  peers-secrets.yaml    # privátní klíče šifrované AES-256-GCM (600)
  tokens.yaml           # aktivní jednorázové tokeny (600)
  certs/                # Let's Encrypt certifikáty (certmagic)
```

**Žádná databáze.** `peers.yaml` je source of truth. Ruční editace souboru automaticky spustí reconcile přes fsnotify.

```
┌─────────────────────────────────────────────┐
│ SERVER                                       │
│  wg-quick@wg0  ←── /etc/wireguard/wg0.conf  │
│  wgmanage      ←── peers.yaml               │
│    │                                         │
│    ├── HTTP API  :443 (jen přes VPN tunel)   │
│    ├── /claim/:token  (veřejné, rate-limit)  │
│    ├── wgctrl (netlink, bez subprocess)      │
│    └── certmagic (Let's Encrypt)             │
│                                              │
│  UDP :51820  ──  WireGuard data plane        │
└─────────────────────────────────────────────┘
```

## Instalace

```bash
# 1. Závislosti
sudo apt install wireguard wireguard-tools golang-go

# 2. Build
git clone ... && cd wgmanage
make build

# 3. Instalace
sudo make install
# → /usr/local/bin/wgmanage
# → /etc/wgmanage/config.toml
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
domain       = "vpn.example.com"   # doménové jméno pro Let's Encrypt
                                   # pokud není, použije se public_ip nebo auto-detekce
# public_ip  = "1.2.3.4"          # explicitní veřejná IP (volitelné)
acme_email   = "admin@example.com"
listen_http  = ":80"               # ACME challenge + redirect
listen_https = "10.10.0.1:443"     # bind jen na WG IP — nedostupné z internetu
data_dir     = "/var/lib/wgmanage"
master_secret = "hex64..."         # wgmanage apikey generate-secret

[auth]
api_key = "hex64..."               # wgmanage apikey generate
# allowed_admin_cidrs = ["1.2.3.4/32"]

[wireguard]
config_dir        = "/etc/wireguard"
monitor_interval  = "30s"
default_token_ttl = "24h"

[smtp]
host     = "smtp.example.com"
port     = 587
user     = "noreply@example.com"
password = "..."
from     = "WireGuard VPN <noreply@example.com>"
starttls = true

[threema]
gateway_id = "*MYGATE1"   # Gateway ID od gateway.threema.ch (začíná *)
api_secret  = "..."

[log]
level  = "info"   # debug | info | warn | error
format = "json"   # json | text
```

### Určení veřejné adresy serveru

Adresa se použije v claim URL a jako WireGuard endpoint v klientských konfiguracích.

| Konfigurace | Výsledek |
|---|---|
| `domain = "vpn.example.com"` | `https://vpn.example.com/claim/...` |
| `public_ip = "1.2.3.4"` | `http://1.2.3.4:PORT/claim/...` |
| Nic nenastaveno | Automatická detekce přes api.ipify.org při startu |

Při startu wgmanage také opraví placeholder endpointy v `peers.yaml` (nastavené při importu) na reálnou adresu.

## Instalace na server s existujícím WireGuard

Pokud WireGuard již běží s existujícími peery, wgmanage je při prvním spuštění automaticky importuje:

```
1. wgmanage detekuje prázdný peers.yaml
2. Načte server privátní klíč z kernelu → uloží šifrovaně
3. Načte subnet, DNS z /etc/wireguard/wg0.conf
4. Prohledá /etc/wireguard/ a /etc/wireguard/clients/ pro client .conf soubory
5. Pokud najde client.conf s privátním klíčem → plný import (lze vydat konfigurace)
6. Ostatní peeři → import bez klíče (viditelní, monitorovaní, klíč nelze zpětně získat)
```

Ruční import (nebo refresh):
```bash
wgmanage import --endpoint vpn.example.com:51820
```

Přejmenování importovaných peerů:
```bash
wgmanage peer patch --peer <uuid> --interface wg0 --name "martin-laptop"
```

## CLI

```bash
# Správa peerů
wgmanage peer list [--interface wg0]
wgmanage peer add   --name "martin-laptop" --interface wg0
wgmanage peer patch --peer <uuid> --interface wg0 --name "nové jméno" [--notes "..."]
wgmanage peer disable --peer <uuid> --interface wg0
wgmanage peer enable  --peer <uuid> --interface wg0
wgmanage peer delete  --peer <uuid> --interface wg0

# Distribuce konfigurace
wgmanage qr    --peer <uuid> --interface wg0          # QR kód v terminálu
wgmanage token create --peer <uuid> --ttl 24          # jednorázový odkaz
wgmanage send email   --peer <uuid> --to user@example.com

# Import z běžícího WireGuard
wgmanage import [--endpoint vpn.example.com:51820]

# Záloha a klíče
wgmanage backup --out backup.zip
wgmanage apikey generate
wgmanage apikey generate-secret
```

## REST API

Všechny admin endpointy: `Authorization: Bearer <api_key>`

```
GET    /api/v1/interfaces
POST   /api/v1/interfaces
GET    /api/v1/interfaces/{iface}
GET    /api/v1/interfaces/{iface}/status           # live stats z kernelu

GET    /api/v1/interfaces/{iface}/peers
POST   /api/v1/interfaces/{iface}/peers            # přidat (auto IP, auto klíče)
GET    /api/v1/interfaces/{iface}/peers/{id}
PATCH  /api/v1/interfaces/{iface}/peers/{id}       # name, notes, expires_at, enabled
DELETE /api/v1/interfaces/{iface}/peers/{id}
POST   /api/v1/interfaces/{iface}/peers/{id}/enable
POST   /api/v1/interfaces/{iface}/peers/{id}/disable
POST   /api/v1/interfaces/{iface}/peers/{id}/rotate-keys  # nový klíčový pár
GET    /api/v1/interfaces/{iface}/peers/{id}/config       # stáhnout .conf (admin)

POST   /api/v1/interfaces/{iface}/peers/{id}/send/email    # odeslat emailem
POST   /api/v1/interfaces/{iface}/peers/{id}/send/threema  # odeslat přes Threema Gateway
POST   /api/v1/interfaces/{iface}/peers/{id}/tokens       # vygenerovat claim token
GET    /api/v1/interfaces/{iface}/peers/{id}/tokens
DELETE /api/v1/tokens/{token}

GET    /api/v1/backup    # ZIP záloha (peers.yaml + peers-secrets.yaml)
GET    /healthz          # liveness (bez auth)
```

Veřejné endpointy (bez auth, rate-limited):
```
GET  /claim/{token}           # stránka s QR + stažení
GET  /claim/{token}/download  # stáhnout .conf (jednorázové — token se zneplatní)
GET  /claim/{token}/qr.png    # QR kód PNG
```

## Web UI

Přístupný na `https://10.10.0.1` (přes VPN tunel). Přihlášení přes API klíč uložený do `localStorage`.

**Funkce:**
- Tabulka peerů s live statusem (online/offline), platností, RX/TX
- Indikátor 🔑 / ⚠ zda má peer privátní klíč (= lze vydat konfiguraci)
- Generování jednorázového odkazu → uživatel naskenuje QR nebo stáhne `.conf`
- Editace peera: jméno, poznámka, platnost (checkbox neomezeně), rotace klíčů
- Přidání / zakázání / smazání peera

## Bezpečnost

| Vrstva | Mechanismus |
|---|---|
| Privátní klíče | AES-256-GCM, klíč z HKDF(master_secret) |
| API auth | Bearer token, `subtle.ConstantTimeCompare` |
| Síťová izolace | Management UI na VPN IP (10.10.0.1), nedostupné z internetu |
| IP allowlist | Volitelné CIDR omezení v config.toml |
| Claim tokeny | HMAC-SHA256 + nonce, jednorázové, TTL 24h, HMAC ověřen i po claim |
| Soubory | `peers-secrets.yaml` perm 600, atomic write (rename), crash-safe |
| In-process safety | `sync.Mutex` — concurrent add requests nemohou dostat stejnou IP |
| systemd | `CAP_NET_ADMIN` (ne root), `ProtectSystem=strict`, `NoNewPrivileges` |
| Rate limiting | 200 req/min (admin), 20 req/min (/claim), auto-GC paměti |
| Validace vstupu | Jméno peera: max 64 znaků, povolené znaky; subnet: CIDR; endpoint: host:port |

## Jak to funguje po restartu

```
1. systemd spustí wg-quick@wg0
   → načte /etc/wireguard/wg0.conf → WireGuard tunel je up

2. systemd spustí wgmanage (After=wg-quick@wg0)
   → detekuje veřejnou IP (pokud není domain/public_ip v configu)
   → opraví placeholder endpointy v peers.yaml
   → načte peers.yaml, dohledá privátní klíče v peers-secrets.yaml
   → wgctrl: porovná deklarovaný stav s kernelem, reconcile
   → zapíše /etc/wireguard/wg0.conf
   → spustí fsnotify watcher na peers.yaml (ruční editace = auto-reconcile)
   → spustí HTTP server + monitoring (každých 30s)

3. Pokud wgctrl není dostupný (chybí CAP_NET_ADMIN, interface down)
   → degraded mode: server nastartuje, web UI funguje, WG sync pozastavena
```

## Degraded mode

Pokud wgctrl není dostupný, server nastartuje v read-only módu:
- Web UI je dostupné, peeři viditelní
- Přidávání/mazání peerů zapíše do `peers.yaml` ale kernel se nesyncuje
- Při příštím reconcile (restart nebo file change) se kernel dohání

## Vývoj a testování

```bash
# Build + testy
make build
make test   # 29 testů — unit + integration + robot testy

# Lokální server bez WG kernelu (degraded mode)
mkdir -p /tmp/wgtest
wgmanage apikey generate-secret   # → master_secret
wgmanage apikey generate          # → api_key

cat > /tmp/wgtest/config.toml << EOF
[server]
listen_https = "127.0.0.1:18443"
data_dir = "/tmp/wgtest"
master_secret = "<vygenerovaný>"
[auth]
api_key = "<vygenerovaný>"
[wireguard]
config_dir = "/tmp/wgtest"
EOF

./build/wgmanage serve --config /tmp/wgtest/config.toml
# Web UI: http://127.0.0.1:18443/
```

## Struktura projektu

```
cmd/wgmanage/main.go        Cobra CLI, DI wiring, graceful shutdown, serve/import/peer/token...
internal/
  config/     TOML konfigurace + auto-detekce veřejné IP (publicip.go)
  model/      Sdílené typy s JSON+YAML tagy (Peer, Token, Interface, Secret)
  store/      YAML storage — peers.go (sync.Mutex + flock), secrets.go, tokens.go
              Vše atomic write (rename), crash-safe, race-condition-free
  wg/         WireGuard core — manager.go (wgctrl), keygen.go, confgen.go,
              ippool.go, reconciler.go, watcher.go, monitor.go, importer.go
              iface.go (ManagerIface + degradedManager)
  api/        HTTP server — router.go, auth.go, peers.go (rotate-keys), tokens.go,
              interfaces.go, export.go, webui.go
  tls/        certmagic ACME setup
  web/static/ Embedded HTMX admin UI (index.html)
```

## Závislosti

| Balíček | Účel |
|---|---|
| `golang.zx2c4.com/wireguard/wgctrl` | Kernel WG control přes netlink |
| `github.com/caddyserver/certmagic` | Let's Encrypt / ACME |
| `github.com/go-chi/chi/v5` | HTTP router |
| `github.com/gofrs/flock` | Cross-process file locking |
| `gopkg.in/yaml.v3` | YAML storage |
| `github.com/fsnotify/fsnotify` | Sledování změn peers.yaml |
| `github.com/skip2/go-qrcode` | QR kódy |
| `github.com/wneessen/go-mail` | SMTP email |
| `github.com/spf13/cobra` | CLI |
| `golang.org/x/crypto` | HKDF derivace šifrovacích klíčů |
