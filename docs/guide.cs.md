# wgmanage

[English](guide.md) · **Čeština** — kompletní dokumentace. Krátký přehled: [README](../README.cs.md)

Nástroj pro správu WireGuardu: jedna binárka, žádná databáze, žádný Docker. Běží jako systemd služba na serveru bez grafiky.

## Co to dělá

- Generuje WireGuard klíče pro nové uživatele (automatické přidělení IP)
- Spravuje peery: přidat / zakázat / smazat / editovat / rotovat klíče
- Distribuuje konfiguraci uživatelům: **QR kód v terminálu**, **jednorázový HTTPS odkaz**, **email (SMTP)**, **Threema**
- Web UI admin dashboard — přihlášení přes API klíč, bez registrace
- HTTPS s automatickým Let's Encrypt certifikátem (ACME) nebo detekce veřejné IP
- Import existujících peerů z běžícího WireGuard (včetně privátních klíčů z client .conf souborů)
- Degraded mode — web UI funguje i když WireGuard interface není dostupný
- Po restartu automaticky reconciluje stav kernelu s `peers.yaml` (přidá, aktualizuje i odebere peery)
- Jedna adresa nebo síť patří vždy jen jednomu tunelu: překrývající se AllowedIPs se odmítnou (viz níže)
- Označí nečinné peery (dlouho bez spojení) a volitelně je sám vypne
- Peer s vlastním klíčem: zařízení si vygeneruje klíče samo, server vydá šablonu konfigurace bez privátního klíče
- Rozhraní v pěti jazycích (angličtina, čeština, polština, španělština, čínština), výchozí je angličtina; přepínač je ve web UI i na stránce jednorázového odkazu
- Služba nikdy nezapisuje soubor, který spouští root: peery jdou do `data_dir/<iface>.peers` a `wg-quick` je načte přes `wg addconf`

## Architektura

```
/var/lib/wgmanage/
  peers.yaml            # deklarativní stav peerů (644, git-friendly, bez privátních klíčů)
  peers-secrets.yaml    # privátní klíče šifrované AES-256-GCM (600)
  tokens.yaml           # jednorázové tokeny — jen SHA-256 hash, ne samotný odkaz (600)
  wg0.peers             # peery pro wg-quick ve formátu `wg setconf` — bez PostUp/skriptů (600)
  certs/                # Let's Encrypt certifikáty (certmagic) nebo self-signed certifikát

/etc/wireguard/         # 700 root — wgmanage sem nezapisuje
  wg0.conf              # [Interface] + PostUp = wg addconf %i /var/lib/wgmanage/wg0.peers (600 root)
```

**Žádná databáze.** `peers.yaml` je source of truth. Ruční editace souboru automaticky spustí reconcile přes fsnotify
(nové peery, změny AllowedIPs/PSK/endpointu, vypnutí i smazání se propíšou do kernelu).

**Hranice oprávnění:** `wg0.conf`, který `wg-quick` spouští jako root (včetně `PostUp`), vlastní jen root a vytváří ho
`sudo wgmanage interface setup`. Služba (uživatel `wgmanage`) zapisuje jen `wg0.peers`, jehož formát žádné příkazy
nezná — kompromitovaná služba tak nezíská root. Ručně přidané `[Peer]` sekce ve `wg0.conf` (např. site-to-site)
wgmanage nechává být a reconciler je z kernelu neodebírá. Jejich veřejný klíč wgmanage nikdy nepřevezme: claim odkaz
i přidání peera s vlastním klíčem ho odmítnou (`409`) a peer s takovým klíčem v `peers.yaml` se nenastaví a hlásí se
jako konflikt. Klíče ručních peerů si wgmanage pamatuje v `<data_dir>/wg0.foreign`, takže je zná i po restartu, když
rozhraní neběží. Pokud rozhraní od startu služby neběželo a ruční peery ještě nikdy neviděla, klíč dodaný klientem
odmítne (`503`, claim odkaz zůstane platný), dokud rozhraní nenaběhne. Chceš-li ručního peera převést pod wgmanage,
odeber ho z `wg0.conf` a z kernelu, nebo použij `wgmanage import`. Po upgradu ze starší verze (před ochranou ručních
peerů) porovnej `<data_dir>/wg0.managed` s `[Peer]` sekcemi `wg0.conf`: klíč ručního peera, který tam starší verze
zapsala, odeber z `wg0.managed`.

```
┌──────────────────────────────────────────────────┐
│ SERVER                                            │
│  wg-quick@wg0  ←── /etc/wireguard/wg0.conf (root)│
│        └ PostUp: wg addconf ← data_dir/wg0.peers │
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
# RHEL/Fedora: sudo dnf install wireguard-tools golang make git  (viz RHEL, Fedora níže)

# 2. Build
git clone https://github.com/LivingLegendcz/wgmanage && cd wgmanage
make build

# 3. Instalace
sudo make install
# → /usr/local/bin/wgmanage
# → /etc/wgmanage/config.toml  (z config.example.toml)
# → /var/lib/wgmanage/
# → /etc/systemd/system/wgmanage.service
# → SELinux modul wgmanage (jen se zapnutým SELinuxem)

# 4. Konfigurace
sudo wgmanage apikey generate-secret   # → master_secret do config.toml
sudo wgmanage apikey generate          # → api_key do config.toml
sudo nano /etc/wgmanage/config.toml

# 5. Spuštění
sudo systemctl enable --now wgmanage      # existující WG se při prvním startu importuje
sudo wgmanage interface setup             # wg0.conf načítá peery z /var/lib/wgmanage/wg0.peers
sudo systemctl enable --now wg-quick@wg0
```

Nový interface vytvořený přes API (`POST /api/v1/interfaces`) potřebuje jednorázově root:
`sudo wgmanage interface setup -i wg1 && sudo systemctl enable --now wg-quick@wg1` (odpověď API ten příkaz vrací).

### RHEL, Fedora, Rocky, Alma (SELinux, firewalld)

**SELinux.** `wg-quick` tu běží v doméně `wireguard_t`. Soubor s peery `/var/lib/wgmanage/wg0.peers` (600, vlastník
`wgmanage`) přečíst nesmí, takže `PostUp = wg addconf …` skončí `fopen: Permission denied` a `wg-quick@wg0` nenastartuje.
V audit logu je pak `denied { dac_read_search }` pro `comm="wg"`. `sudo make install` proto se zapnutým SELinuxem nainstaluje
modul [`selinux/wgmanage.cil`](../selinux/wgmanage.cil):

- `data_dir` dostane vlastní typ `wgmanage_var_lib_t` (značení `/var/lib/wgmanage(/.*)?` je součástí modulu),
- `wireguard_t` smí tento adresář jen číst, zbytek `/var/lib` mu zůstane zavřený,
- pravidla pro `wireguard_t` jsou v bloku `optional`: na systému bez politiky pro WireGuard se modul nainstaluje, jen nic nepovolí.

```bash
sudo semodule -i selinux/wgmanage.cil && sudo restorecon -R /var/lib/wgmanage   # ruční instalace (dělá ji make install)
semodule -l | grep wgmanage
ls -Z /var/lib/wgmanage/wg0.peers                   # …:wgmanage_var_lib_t:s0
sudo ausearch -m avc -ts recent -c wg               # žádné zamítnutí
```

Jiný `data_dir` potřebuje stejné značení: `sudo semanage fcontext -a -e /var/lib/wgmanage /srv/wgmanage && sudo restorecon -R /srv/wgmanage`.

**firewalld.** NAT a forwarding nastav ve firewalld a `nat_interface` nech prázdné (pravidla iptables z `PostUp` by žila
mimo firewalld). Dej `wg0` vlastní zónu. Nedávej ho do `public` s přeposíláním: firewalld přeposílá mezi všemi
rozhraními zóny, takže by pak zařízení zvenku mohla otevírat spojení do VPN. Admin UI na `10.10.0.1:443` povol jen
admin peerům a cestu do internetu nastav politikou:

```bash
sudo firewall-cmd --permanent --add-service=wireguard          # UDP 51820 (v public)
sudo firewall-cmd --permanent --add-masquerade                 # klienti s AllowedIPs 0.0.0.0/0 ven do internetu
sudo firewall-cmd --permanent --new-zone=wireguard
sudo firewall-cmd --permanent --zone=wireguard --change-interface=wg0
sudo firewall-cmd --permanent --zone=wireguard --add-forward   # peeři na sebe vidí
sudo firewall-cmd --permanent --zone=wireguard --add-service=ssh   # SSH i přes VPN (tvůj port, pokud není 22)
sudo firewall-cmd --permanent --zone=wireguard --add-rich-rule='rule family=ipv4 source address=10.10.0.2/32 destination address=10.10.0.1/32 port port=443 protocol=tcp accept'
sudo firewall-cmd --permanent --new-policy=wireguard-out
sudo firewall-cmd --permanent --policy=wireguard-out --add-ingress-zone=wireguard
sudo firewall-cmd --permanent --policy=wireguard-out --add-egress-zone=public
sudo firewall-cmd --permanent --policy=wireguard-out --set-target=ACCEPT
for n in 10.0.0.0/8 100.64.0.0/10 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16; do
  sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule="rule family=ipv4 destination address=$n reject"
done                                                           # do internetu, ne do místních sítí serveru
sudo firewall-cmd --reload
```

Nová zóna nabízí VPN jen to, co do ní přidáš: SSH a cokoli dalšího má server peerům poskytovat. Při změně zón měj
otevřené druhé SSH okno. Pravidla reject drží peery mimo privátní sítě, ke kterým je server připojený. Pro síť, do které má klient přes VPN
chodit, přidej pravidlo accept s `priority=-1` a adresou toho klienta jako zdrojem. Když `wg0` už sdílí zónu
s vnějškem, kontrola firewallu v panelu nabídne příkazy, které zkopírují služby, porty, protokoly a rich rules té zóny
a každému klientovi povolí sítě, které směruje. Cíl zóny nekopírují: je-li stará zóna `trusted` nebo má cíl
`ACCEPT`, přidej do nové zóny, co VPN od serveru potřebuje. Rich rules drž ve shodě s `allowed_admin_cidrs`. Potřebuje firewalld 0.9 nebo novější (RHEL 8.6+, RHEL 9). Každé
`--add-ingress-zone` a `--add-egress-zone` musí být v samostatném příkazu. Pokud `wg0` spravuje NetworkManager
(`nmcli device` u něj ukazuje připojení), nastav zónu tam: `sudo nmcli connection modify <připojení> connection.zone wireguard`.

**sudo.** `secure_path` neobsahuje `/usr/local/bin`, CLI pod sudo spouštěj s cestou: `sudo /usr/local/bin/wgmanage …`.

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
listen_public = ":443"              # jen /claim/* pro nové uživatele bez VPN (lze i se stejným portem jako listen_https)
# insecure_http = false             # true = bez domény čisté HTTP (jen pro vývoj!)
data_dir      = "/var/lib/wgmanage"
master_secret = "hex64..."          # wgmanage apikey generate-secret  (POVINNÉ)
language      = "en"                # en | cs | pl | es | zh: stránky odkazů, e-maily/Threema, komentáře v .conf (viz Jazyky)

[auth]
api_key = "hex64..."                # wgmanage apikey generate  (POVINNÉ)
allowed_admin_cidrs = ["10.10.0.2/32"]  # DOPORUČENO: jen admin peeři; prázdné = admin API vidí každý, kdo dosáhne na listen_https (i všichni VPN klienti)

[wireguard]
config_dir        = "/etc/wireguard"
monitor_interval  = "30s"
default_token_ttl = "24h"           # 1h–720h, použije se i pro e-mail a Threemu
nat_interface     = "eth0"          # MASQUERADE ve wg0.conf, který NOVĚ vytvoří `sudo wgmanage interface setup` (prázdné = bez NAT)
idle_days         = 60              # peer bez spojení tolik dní = nečinný (0 = vypnuto)
idle_action       = "mark"          # "mark" = jen označit v UI/CLI, "disable" = i automaticky vypnout

[smtp]
# Gmail: získej App password na myaccount.google.com/apppasswords (vyžaduje 2FA)
host     = "smtp.gmail.com"
port     = 587
user     = "tvuj@gmail.com"
password = "xxxx xxxx xxxx xxxx"
from     = "WireGuard VPN <tvuj@gmail.com>"
# starttls = false  # jen pro interní relay bez TLS (např. port 25); výchozí: TLS povinné (465 = implicitní TLS), bez TLS jen relay na localhostu
attach_config = false  # true = přiložit .conf a QR (obsahují privátní klíč) — výchozí je jen odkaz

[threema]
# Threema Gateway: registrace na gateway.threema.ch
gateway_id  = "*MYGATE1"   # začíná *
api_secret  = "..."
private_key = "hex64..."   # E2E gateway ID: zprávy end-to-end šifrované (send_e2e); bez klíče čte odkaz i provozovatel brány

[log]
level  = "info"   # debug | info | warn | error
format = "json"   # json | text (text je čitelnější při vývoji)
```

### Určení veřejné adresy serveru

Adresa se použije v claim URL a jako WireGuard endpoint v klientských konfiguracích.

| Konfigurace | Výsledek |
|---|---|
| `domain = "vpn.example.com"` | `https://vpn.example.com/claim/...` (Let's Encrypt) |
| `public_ip = "1.2.3.4"` | `https://1.2.3.4[:PORT]/claim/...` (self-signed certifikát, otisk: `wgmanage tls fingerprint`) |
| Nic nenastaveno | Auto-detekce přes 3 služby; platí jen adresa, na které se shodnou aspoň 2 (jinak nastav `public_ip`) |

Port v odkazu se bere z `listen_public`, pokud je nastavené, jinak z `listen_https`.
Bez domény server používá self-signed certifikát uložený v `data_dir/certs/` (stabilní otisk napříč restarty,
při změně veřejné IP se přegeneruje); čisté HTTP jen s `insecure_http = true` (spolu s veřejným `listen_public` ho server odmítne spustit, privátní klíče by šly internetem nešifrovaně). Koncový uživatel otisk ověřit neumí,
proto pro claim odkazy z internetu doporučujeme doménu.

### Veřejné claim odkazy (`listen_public`)

`listen_https` typicky poslouchá jen na VPN adrese, takže nový uživatel bez VPN by svůj odkaz neotevřel.
`listen_public` obsluhuje **jen** `/claim/*`, `/assets/*` (styly a skripty claim stránky, bez výpisu adresáře) a `/healthz` – admin API ani web UI na něm nejsou.
`listen_public = ":443"` spolu s `listen_https = "10.10.0.1:443"` funguje i na cloudových VM za NAT: wgmanage
otevře jeden socket na `:443` a požadavky na 10.10.0.1 obslouží admin rozhraním, všechny ostatní jen claim stránkami.
Bez `listen_public` a s privátní `listen_https` server při startu varuje, že odkazy nebudou z internetu dostupné.

### Doporučené nasazení: do internetu jen claim odkazy

Admin rozhraní patří jen do VPN, do internetu jdou jen jednorázové odkazy pro nové uživatele.

```toml
[server]
domain        = "vpn.example.com"   # Let's Encrypt, uživatel nemusí ověřovat otisk certifikátu
listen_http   = ":80"               # jen ACME výzva a přesměrování na HTTPS
listen_https  = "10.10.0.1:443"     # admin UI a API jen na VPN adrese
listen_public = ":443"              # z internetu jen /claim/*, /assets/* a /healthz

[auth]
allowed_admin_cidrs = ["10.10.0.0/24"]   # admin jen ze zdrojových adres VPN
```

- **Admin jen z VPN.** `listen_https` nech na VPN adrese a nastav `allowed_admin_cidrs` na podsíť VPN (nebo jen na adresy správců). Linux přijme paket pro 10.10.0.1 na kterémkoli rozhraní, takže soused v téže síti (u cloudu i jiný zákazník ve stejné podsíti) by se jinak na admin dostal i mimo VPN. Allowlist kontroluje zdrojovou adresu, a tu WireGuard u peera vynucuje. Pokud `listen_https` neposlouchá na privátní adrese, server při startu varuje, že admin může být dostupný z internetu.
- **Firewall.** Z internetu otevři jen 80/tcp, 443/tcp a UDP port WireGuardu.
- **Limity.** Odkaz, který server zná (platný, použitý i prošlý), má jen vlastní limit 30 požadavků za minutu a do limitů na klienta se nepočítá. Záplava vymyšlených odkazů z jakkoli velkého botnetu nebo IPv6 rozsahu tak skutečnému uživateli otevření nezablokuje a uživatel s použitým odkazem dostane stránku „Odkaz už neplatí“. Vymyšlené odkazy mají limit 60 požadavků za minutu na IPv6 /48 (IPv4: na adresu), 20 na IPv4 adresu nebo IPv6 /64 a 600 za minutu dohromady. Tabulky limitů mají strop 100 000 klientů, takže útok z obrovského rozsahu nezahltí paměť. Odkaz je jednorázový, náhodný a s omezenou platností (`default_token_ttl`), uhodnout ho nejde.
- **fail2ban.** V `contrib/fail2ban/` je filtr a jail. Zachytí neúspěšná přihlášení k adminu, odmítnutí allowlistem a souhrny zahozených bezpečnostních hlášek, v obou formátech logu. Kopíruj je do `/etc/fail2ban/filter.d/` a `/etc/fail2ban/jail.d/` a spusť `systemctl reload fail2ban`. Ověření: `fail2ban-regex systemd-journal[journalmatch='_SYSTEMD_UNIT=wgmanage.service'] /etc/fail2ban/filter.d/wgmanage.conf`. Bezpečnostní hlášky mají vlastní rozpočet: první hláška každého zdroje v 10s okně se zapíše vždy, dalších nejvýš 10 na zdroj a 1000 celkem, a za každý zdroj se zahozenými hláškami přijde souhrnný řádek s jeho IP. Velký rozsah adres se počítá jako jeden zdroj (IPv6 nejvýš 16 sítí /64 na /48 a 16 /48 na /32, IPv4 obdobně /24 a /16), takže ani držitel velkého IPv6 rozsahu neskryje hlášky jiného klienta. fail2ban banuje jednotlivé adresy, kdežto útočník s IPv6 může střídat adresy ve své /64 a na `maxretry` nedosáhnout. Admin je ale jen ve VPN, kde má každý peer jedinou adresu. Kdo admin přesto vystaví, může v akci banovat celou /64 (nftables set s `flags interval` a maskou /64).
- **Reverse proxy (volitelně).** wgmanage proxy nepotřebuje. Pokud ji přesto předřadíš (nginx, Caddy, HAProxy), nastav `trusted_proxies` na její adresu. Jinak všichni klienti vypadají jako proxy a limity, allowlist i fail2ban přestanou fungovat. wgmanage pak věří `X-Forwarded-For` jen od těchto adres a vezme z něj nejpravější adresu, která není důvěryhodná proxy. Hodnoty, které poslal sám klient, se tak ignorují. Proxy musí adresu klienta do hlavičky přidávat (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, Caddy to dělá sám). Na admin rozhraní proxy nepouštěj, posílej na ni jen `/claim/`, `/assets/` a `/healthz`. Uváděj jen adresy proxy: pro široký nebo veřejný rozsah server při startu varuje, protože každá adresa v něm si může klientskou IP nastavit sama.

```toml
[server]
listen_public   = "127.0.0.1:8443"   # proxy na stejném stroji
trusted_proxies = ["127.0.0.1", "::1"]
```

Při startu wgmanage automaticky opraví placeholder endpointy v `peers.yaml` (nastavené při importu) na reálnou adresu.

## Instalace na server s existujícím WireGuard

Pokud WireGuard již běží s existujícími peery, wgmanage je při **prvním spuštění** automaticky importuje — žádná ruční konfigurace není potřeba:

```
1. Detekuje prázdný peers.yaml
2. Načte server privátní klíč z kernelu → uloží šifrovaně do peers-secrets.yaml
3. Načte subnet, adresu serveru, DNS (i search domény) a Endpoint/PersistentKeepalive site-to-site peerů z /etc/wireguard/wg0.conf
4. Prohledá /etc/wireguard/ a /etc/wireguard/clients/ pro client .conf soubory
5. Pokud najde client.conf s privátním klíčem → plný import (lze okamžitě vydat konfigurace)
6. Ostatní peeři → import bez klíče (viditelní a monitorovaní, klíč nelze zpětně získat)
```

Ruční import / refresh:
```bash
sudo wgmanage import [--endpoint vpn.example.com]   # port se bere z ListenPort každého interfacu
sudo wgmanage interface setup                       # převede wg0.conf na načítání wg0.peers
```

Přejmenování importovaných peerů:
```bash
wgmanage peer patch --peer <uuid> --interface wg0 --name "martin-laptop"
```

## CLI

CLI lze spouštět přes `sudo`: soubory, které zapíše, dostanou vlastníka datového adresáře (uživatel `wgmanage`),
takže je běžící služba dál přečte. Root-owned soubory po starších verzích se při spuštění CLI pod rootem opraví.
Kernel aktualizuje běžící služba (sleduje `peers.yaml`).

```bash
# Správa peerů
wgmanage peer list    [--interface wg0]
wgmanage peer add     --name "martin-laptop" --interface wg0 [--notes "..."] [--public-key <base64>] \
                      [--route-mode full|full_nokill|full_lan|split|custom] [--routes 192.168.1.0/24]
wgmanage peer route-modes                             # režimy směrování a jak se chovají
wgmanage peer template --peer <uuid> --interface wg0   # šablona .conf pro peera s vlastním klíčem
wgmanage peer patch   --peer <uuid> --interface wg0 --name "nové jméno" [--route-mode split --routes ...]
wgmanage peer disable --peer <uuid> --interface wg0
wgmanage peer enable  --peer <uuid> --interface wg0
wgmanage peer delete  --peer <uuid> --interface wg0

# Distribuce konfigurace
wgmanage qr           --peer <uuid> --interface wg0   # QR kód v terminálu (ASCII)
wgmanage token create --peer <uuid> --ttl 24          # jednorázový HTTPS odkaz
wgmanage send email   --peer <uuid> --to user@example.com

# Import z běžícího WireGuard a nastavení wg-quick (root)
wgmanage import [--endpoint vpn.example.com]
wgmanage interface setup [-i wg0]
wgmanage tls fingerprint                              # otisk self-signed certifikátu

# Audit log
wgmanage audit tail [-n 50] [--json]                # poslední změny (kdo, odkud, co)
wgmanage audit verify [--file zaloha/audit.jsonl]   # ověří neporušenost hash řetězce (i odrotované soubory)
wgmanage audit verify --from-journal                # navíc ověří, že log nebyl useknut (seq a hash z journalu)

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
PATCH  /api/v1/interfaces/{iface}                  # dns, route_mode, routes (výchozí směrování klientů)
GET    /api/v1/interfaces/{iface}/status           # live stats z kernelu
GET    /api/v1/interfaces/{iface}/network          # peeři a služby se stavem (?check=1 = zkontrolovat služby hned)
GET    /api/v1/interfaces/{iface}/firewall         # kontrola firewallu, jen pro tento interface
POST   /api/v1/interfaces/{iface}/services         # přidat službu (name, type, peer_id, address, ports)
PATCH  /api/v1/interfaces/{iface}/services/{id}    # upravit / smazat službu
DELETE /api/v1/interfaces/{iface}/services/{id}

# Peers
GET    /api/v1/interfaces/{iface}/peers
POST   /api/v1/interfaces/{iface}/peers            # přidat (auto IP, auto klíče; s "public_key" = vlastní klíč klienta; route_mode, routes, dns)
GET    /api/v1/interfaces/{iface}/peers/{id}
PATCH  /api/v1/interfaces/{iface}/peers/{id}       # name, notes, expires_at, enabled, route_mode, routes, dns (null = podle interface), device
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
GET    /api/v1/route-modes       # režimy směrování s vysvětlením chování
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
| Přidat peera | Jméno, poznámka, platnost, režim směrování s vysvětlením chování, DNS |
| Editovat peera | Přejmenovat, upravit poznámku, změnit platnost, směrování a DNS (zařízení pak potřebuje novou konfiguraci), rotovat klíče |
| 🔗 Odkaz | Jednorázový HTTPS claim link (24h) — klíče si uživatel vygeneruje v prohlížeči, pak naskenuje QR nebo stáhne `.conf` |
| Audit log | Záložka se všemi změnami a stavem hash řetězce |
| 📧 Email | Odeslat claim link na e-mail (`.conf` + QR jen s `attach_config = true`) |
| 🔒 Threema | Odeslat claim link na Threema ID uživatele |
| Zakázat / Smazat | Okamžité odpojení z kernelu, nevratné smazání klíčů |
| Záloha | Stáhnout ZIP se všemi daty |
| Jazyk | Přepínač angličtina / čeština / polština / španělština / čínština (viz [Jazyky](#jazyky)) |

## Jazyky

wgmanage mluví anglicky (výchozí), česky, polsky, španělsky a čínsky.

- **Web UI:** přepínač jazyka je v horní liště a na přihlašovací obrazovce. Volba se pamatuje v prohlížeči (`localStorage`), bez ní je UI anglicky. Spolu s jazykem se mění i formát čísel a dat.
- **Stránka jednorázového odkazu:** jazyk určuje `server.language` v `config.toml` (výchozí `en`). Uživatel ho může na stránce přepnout (odkazy nahoře přidají `?lang=cs` apod.); odkaz se tím nespotřebuje.
- **E-mail a Threema, komentáře ve vygenerovaném `.conf`, popisy režimů směrování v CLI:** jazyk podle `server.language`. Web UI si popisy režimů načítá ve svém jazyce (`GET /api/v1/route-modes?lang=cs`).
- **CLI, logy a chybové hlášky API** jsou anglicky.

Překlady jsou v `internal/web/static/i18n.js` (web UI) a `internal/i18n/` (serverové texty, popisy režimů v `internal/model/routes_i18n.go`). Testy hlídají, že v každém jazyce je každý text. Nový jazyk se přidá novým blokem v obou katalozích.

## Směrování provozu klienta (route mode)

Režim určuje řádek `AllowedIPs` v konfiguraci klienta, tedy co klient posílá do tunelu. Na serveru se nic nemění.
Výchozí režim se nastaví u interface (při jeho vytvoření, později přes API), každý peer ho může přepsat.
Změna platí pro nově stažené konfigurace: kdo už `.conf` má, musí si stáhnout novou.

| Režim | AllowedIPs | Chování |
|---|---|---|
| `full` (výchozí) | `0.0.0.0/0, ::/0` | Všechno přes VPN. Windows zapne kill switch („Block untunneled traffic“), blokuje i LAN. |
| `full_nokill` | `0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1` | Všechno přes VPN, ale bez kill switche: LAN zůstane dostupná, po vypnutí tunelu jde provoz napřímo. |
| `full_lan` | internet bez soukromých rozsahů | Internet přes VPN, 10/8, 172.16/12, 192.168/16, link-local a multicast napřímo. Podsíť VPN a zadané sítě vždy přes VPN. |
| `split` | podsíť VPN + sítě | Jen VPN, sítě u interface a peera a sítě za ostatními peery (site-to-site). Internet napřímo. |
| `custom` | přesně `routes` peera | Jen zadané sítě. |

Podrobný popis (výpadek spojení, platformy, NAT, DNS) ukazuje web UI u volby režimu a `wgmanage peer route-modes`;
režim se zapíše i jako komentář do vygenerovaného `.conf`.
Plné režimy (`full*`) potřebují na serveru NAT (`nat_interface`). Android má skutečný kill switch v systému
(Trvalá VPN + Blokovat připojení bez VPN).

## Bezpečnost

### Klíče generované v prohlížeči

Claim stránka vygeneruje pár klíčů X25519 přímo v prohlížeči uživatele (WebCrypto, se záložní implementací v JS). Na server odejde jen veřejný klíč; server k němu vytvoří nový preshared klíč a vrátí konfiguraci se zástupným textem místo privátního klíče. Prohlížeč si ji doplní, vykreslí QR kód a nabídne soubor ke stažení. Server privátní klíč nikdy nevidí, v `peers-secrets.yaml` zůstane jen PSK a peer je v UI označen 🔐 *klíč u klienta*. Únik serveru tak neznamená únik klíčů klientů.

Takové peery nejde poslat e-mailem/Threemou s přiloženou konfigurací (server ji neumí sestavit); nový odkaz ale funguje vždy a uživatel si při něm vytvoří nové klíče. Pokud server privátní klíč má (peeři vytvoření dřív), nabízí claim stránka i původní cestu jako záložní.

### Peer s vlastním klíčem

Zařízení, které si klíče vytvoří samo (router, firemní notebook: `wg genkey | tee priv | wg pubkey`), se přidá jen
s veřejným klíčem: ve web UI v panelu *Přidat peera* pod *Vlastní veřejný klíč*, v CLI `peer add --public-key …`, přes API
`POST …/peers` s `"public_key"`. Server uloží jen PSK. Konfiguraci pak vydá jako šablonu (web UI *Šablona .conf*,
`wgmanage peer template`, `GET …/config`): je kompletní kromě řádku `PrivateKey`, kde je zástupný text
`<PASTE-THE-DEVICE-PRIVATE-KEY-HERE>`. Dokud ho uživatel nenahradí, `wg-quick` konfiguraci odmítne.

Pro ruční zadání do zařízení (např. routeru UniFi) není soubor potřeba: web UI ukáže hodnoty hned po přidání peera
a později v *Detailu* pod *Ukázat hodnoty*, každou s tlačítkem na kopírování. Předsdílený klíč je skrytý, dokud na něj
neklikneš. Každé otevření se zapíše do audit logu jako `peer.config_export`.

### Překrývající se AllowedIPs

WireGuard překryv nehlásí: stejná adresa nastavená druhému peerovi mu potichu „přejde“ a z prvního tunelu zmizí,
překrývající se síť zase přebere část provozu. wgmanage proto dovolí každou adresu a síť jen jednomu aktivnímu peerovi:

- automatické přidělení IP přeskočí i adresy uvnitř sítí, které už nějaký peer routuje (např. `10.10.0.64/26` site-to-site peera);
- zapnout vypnutého peera, jehož adresu mezitím používá jiný, nejde (API `409`, CLI chyba);
- když překryv vznikne ruční úpravou `peers.yaml` nebo importem, dostane adresu peer, který je v souboru dřív.
  Ten pozdější se nenastaví do kernelu ani do `wg0.peers`, v UI má štítek *konflikt IP* (filtr *Konflikt IP*),
  v `peer list` status `konflikt IP` a reconcile to loguje. Ručně psané `[Peer]` sekce ve `wg0.conf` mají přednost vždy.

### Nečinní peery

Monitor si do `data_dir/activity.yaml` ukládá poslední handshake každého peera (kernel ho po restartu zapomene).
Aktivní peer, který se nepřipojil `idle_days` dní (nebo se od vytvoření nepřipojil vůbec), je *nečinný*: štítek a filtr
v UI, status v `peer list`. S `idle_action = "disable"` ho monitor i vypne (jako po expiraci: zmizí z kernelu, odkazy
přestanou platit, v audit logu `peer.auto_disable`). Po upgradu se počítá od prvního startu nové verze, takže staré
peery nezačnou být nečinné hned. Dokud je interface dole, monitor nikoho jako nečinného nevypne.

### Síť: zařízení, služby, firewall

Záložka **Síť** ukazuje, co je ve VPN a jestli to firewall na serveru pustí.

- **Zařízení.** Všichni peeři se stavem a typem, který jim vybereš (telefon, router, …). Vypíšou se i peeři přidaní do WireGuardu ručně.
- **Služby.** Věci za peerem, třeba tiskárna za routerem, který přesměrovává port 9100.
  Služba může mít víc TCP portů (`9100, 515`), každý se kontroluje zvlášť. V řádku jsou všechny porty, ty s chybou první; co je špatně a proč, vysvětlí ikona (i). Přesměrování v routeru wgmanage nevidí, proto je
  přidáváš ručně. Když je záložka otevřená, server nejvýš jednou za minutu otevře TCP port a hned ho zavře, nic neposílá (tiskárna by to
  vytiskla). Adresa musí vést k danému peerovi a server ji zkouší jen tehdy, když k ní jeho vlastní cesta vede přes WireGuard (jinak
  „nesměrováno“), takže nejde oslovit nic mimo VPN.
- **Firewall.** Odpovědi jen pro čtení a jen pro tento interface: jestli je otevřený port WireGuardu, jestli se peeři dostanou k sobě,
  na internet a ke službám, kdo otevře panel (firewall a `allowed_admin_cidrs` dohromady) a že zvenku nejde otevřít spojení do VPN.
  Povolené a blokované položky mají vlastní tabulky, co není v pořádku, je nahoře.
  Služba má jeden stav pro všechny porty, vypíše je ikona (i).
  S firewalld se u blokované položky ukážou
  příkazy, které ji povolí. Pravidla, která se VPN netýkají, proces serveru nikdy neopustí.

Stavy vypadají v celém panelu stejně: ✓ funguje, ✕ nefunguje, ! stojí za kontrolu, – je neaktivní nebo neznámé. Ikona (i) vedle stavu ho vysvětlí.

Kontrola čte nftables přes netlink (používá je firewalld, ufw i iptables-nft) a spočítá, co se stane s paketem. Stačí jí `CAP_NET_ADMIN`,
které služba už má. Pravidla starého iptables-legacy přečíst nejdou, panel pak napíše, že výsledek nejde určit. Nevidí ani firewall před
serverem (u poskytovatele hostingu).

### Audit log

Každá změna přes API, CLI i claim odkaz (vytvoření, úprava, zapnutí/vypnutí, smazání, rotace klíčů, export konfigurace, odeslání, vytvoření/revokace odkazu, záloha, neúspěšné přihlášení) se zapíše do `data_dir/audit.jsonl`: kdo (`api-key`, `cli:<uživatel>`, `claim-link`), odkud (IP, request ID), co a s jakým výsledkem. Do logu se nikdy nedostanou klíče, tokeny ani konfigurace. Každý záznam obsahuje HMAC‑SHA256 (klíč odvozený z `master_secret`) navázaný na předchozí záznam, takže změna, smazání nebo přeházení záznamů se pozná (`wgmanage audit verify`, záložka v UI). Záznamy jdou zároveň do journald (`journalctl -u wgmanage | grep audit`), včetně `seq` a `hash`.

Log se rotuje podle velikosti: při 8 MiB se `audit.jsonl` přesune na `audit.jsonl.1` (starší na `.2` … `.4`, nejstarší se smaže), takže nikdy nezabere víc než asi 40 MiB. Řetězec pokračuje přes soubory a `audit verify` je ověří všechny. Smazání posledních záznamů řetězec neporuší. Odhalí ho porovnání s journalem, který leží mimo datový adresář: stačí `sudo wgmanage audit verify --from-journal` (vezme `seq` a `hash` posledního záznamu z journalu jednotky `wgmanage`). Ručně: `journalctl -u wgmanage -o cat -g '^\{"time":"[^"]*","level":"INFO","msg":"audit",' | tail -n 1` (pro `log.format = "text"` použij `-g '^time=\S+ level=INFO msg=audit '`; vzor musí být ukotvený na začátek řádku, jinak ho podvrhne i cesta HTTP požadavku) a pak `wgmanage audit verify --expect-seq <seq> --expect-hash <hash>`. Odrotované soubory musí mít aspoň velikost limitu rotace, takže smazání starší historie a rozdělení zbytku do menších souborů `verify` také pozná. Každá rotace se zapíše do journalu (`audit: rotated` s `next_seq`). Každá logovaná hodnota se zkracuje na 1 KiB (cesta a metoda HTTP požadavku ještě víc), takže žádný řádek se nepřiblíží limitu, při kterém ho journald rozdělí, a záznam auditu v journalu nejde podvrhnout. `--from-journal` navíc čte journal jako JSON a vynechá rozdělené řádky (`_LINE_BREAK`) i jejich pokračování. Řádky vyvolané požadavky služba sama vzorkuje: přístupový log nejvýš 50 řádků za 10 s, bezpečnostní hlášky (neúspěšná přihlášení, odmítnutí allowlistem) mají vlastní rozpočet (viz [Doporučené nasazení](#doporučené-nasazení-do-internetu-jen-claim-odkazy)): první hláška každého zdroje se zapíše vždy, dalších nejvýš 10 za 10 s na zdroj a 1000 celkem, a za každý zdroj se zahozenými hláškami přijde souhrnný řádek s jeho IP. Zahlcení přístupového logu tak neskryje neúspěšná přihlášení před fail2banem a jeden zdroj nevytlačí hlášky jiného. `wgmanage.service` navíc vypíná rate limit journaldu (`LogRateLimitIntervalSec=0`), takže zahlcení požadavky nezpůsobí, že journald zahodí i řádky auditu. Pokud journald přesto zprávy služby po posledním záznamu auditu zahodil, `--from-journal` skončí chybou. Tahle ochrana vyžaduje **systemd 240 nebo novější**: starší verze `LogRateLimitIntervalSec` v unitu ignorují a hlášku o zahozených zprávách nemusí zapsat tak, aby ji `--from-journal` našel (verzi ukáže `systemctl --version`). `verify` přijme jen řádky přesně v tom tvaru, v jakém je wgmanage zapsal: log uložený v editoru nebo přenesený přes Windows (CRLF, BOM) neprojde.

| Vrstva | Mechanismus |
|---|---|
| Privátní klíče | AES-256-GCM, klíč z HKDF(master_secret), AAD = ID záznamu + pole (šifrované klíče nejde prohodit mezi peery), plaintext pouze v RAM |
| API auth | Bearer token, `subtle.ConstantTimeCompare` (ochrana proti timing útokům) |
| Síťová izolace | Management UI binduje na VPN IP (10.10.0.1), nedostupné z internetu |
| IP allowlist | Volitelné CIDR omezení přístupu k admin API |
| Claim tokeny | HMAC-SHA256 + nonce, jednorázové (QR i soubor jen v jedné POST odpovědi), TTL 1h–30 dní, na disku jen SHA-256 hash, v logu maskované; rotace klíčů, vypnutí, expirace i smazání peera vydané odkazy zneplatní |
| Konfigurace WG | Validace jména interface, DNS, endpointu i jména peera, IPv6 zóny (`%…`) odmítnuté; každá hodnota se těsně před zápisem kontroluje na řídicí znaky, `#`, `[`, `%`; fuzz testy |
| Hranice root/služba | Služba zapisuje jen `data_dir/<iface>.peers` (formát `wg setconf`, žádné hooky); `wg0.conf` vlastní root, `/etc/wireguard` je 700 |
| SELinux (RHEL/Fedora) | Modul `wgmanage`: `wg-quick` (`wireguard_t`) smí číst jen `data_dir` (`wgmanage_var_lib_t`), nic dalšího v `/var/lib` |
| Expirace | Prošlý peer se nedostane do kernelu ani do `wg0.peers`, nejde znovu zapnout a jeho odkazy nefungují (i když je interface dole) |
| HTTP server | Timeouty (slowloris), limit těla 64 KB, graceful shutdown na SIGTERM, `X-Forwarded-For` se ignoruje |
| Soubory | Atomic write (tmp + fsync + rename + fsync adresáře), `peers-secrets.yaml` perm 600, při běhu pod rootem vlastník = vlastník data_dir |
| In-process safety | `sync.Mutex` + flock — concurrent requests nemohou dostat stejnou IP |
| Rotace klíčů | `rotate-keys` ověří peera předem, při chybě vrátí původní klíč |
| systemd | `CAP_NET_ADMIN` (ne root), `ProtectSystem=strict`, `NoNewPrivileges=true`, seccomp `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, `MemoryDenyWriteExecute`, `Protect*` (ověř `systemd-analyze security wgmanage`) |
| Web UI / claim | CSP bez `unsafe-inline` (`script-src 'self'; style-src 'self'`), žádné inline skripty, styly ani `onclick` |
| CI | GitHub Actions: build, `go vet`, testy s `-race`, gofmt, staticcheck, govulncheck, kontrola systemd unitu; Dependabot. Týdenní govulncheck nad main běží mimo GitHub Actions |
| Rate limiting | Klouzavé okno; 200 req/min (admin), 20 req/min (/claim) na IPv4 adresu nebo IPv6 /64, 60 req/min (/claim) na IPv6 /48 a globálně 600 req/min pro neznámé odkazy; známý odkaz jen 30 req/min na odkaz; tabulky se stropem 100 000 klientů |
| Audit přihlášení | Neúspěšná autentizace a odmítnutí allowlistem se logují s IP (pro fail2ban), s vlastním rozpočtem na zdroj, takže je zahlcení jinými požadavky neskryje; filtr a jail v `contrib/fail2ban/` |
| Validace vstupu | Název: max 64 znaků; subnet: CIDR max /16, bez překryvu s jiným interfacem; port: unikátní; endpoint: hostname/IP + port; DNS: IP + search domény |
| Konfigurace | `api_key` a `master_secret` povinné (min. 32 znaků, aspoň 10 různých znaků, bez mezer), chybějící soubor = chyba |
| Detekce IP | Shoda aspoň dvou ze tří služeb, jen veřejné adresy |
| Threema | S `private_key` end-to-end šifrování (NaCl box), jinak varování při startu |

## Jak to funguje po restartu

```
1. systemd spustí wg-quick@wg0
   → načte /etc/wireguard/wg0.conf, PostUp `wg addconf` načte peery z data_dir/wg0.peers → tunel je up

2. systemd spustí wgmanage (After=wg-quick@wg0)
   → detekuje veřejnou IP (paralelně, max 4s timeout)
   → opraví placeholder endpointy v peers.yaml na reálnou adresu
   → auto-import pokud peers.yaml prázdný (viz sekce výše)
   → načte peers.yaml, dohledá privátní klíče v peers-secrets.yaml
   → převede staré tokeny (plaintext → hash) a peers-secrets.yaml na formát v2 (AAD)
   → wgctrl: porovná deklarovaný stav s kernelem → přidá, aktualizuje (AllowedIPs, PSK, keepalive, endpoint) a odebere peery
   → zapíše data_dir/wg0.peers (jen aktivní peeři; /etc/wireguard nepíše)
   → spustí fsnotify watcher na data_dir/peers.yaml (ruční editace = auto-reconcile do 500ms)
   → spustí HTTP server + monitoring goroutinu (každých 30s: stats, kontrola expirace i při vypnutém interfacu)

3. Pokud wgctrl není dostupný (chybí CAP_NET_ADMIN nebo interface down)
   → degraded mode: server nastartuje, web UI funguje, WG sync pozastavena
   → při příštím reconcile (restart nebo file change) se kernel dohání
```

## Upgrade ze starší verze (UPGRADING)

```bash
sudo systemctl stop wgmanage
sudo make install                 # chown -R /var/lib/wgmanage, /etc/wireguard zpět na 700 root, wgmanage interface setup
sudo systemctl start wgmanage
sudo systemctl restart wg-quick@wg0   # načte peery z /var/lib/wgmanage/wg0.peers
```

Změny, které mohou vyžadovat zásah:

- **`/etc/wireguard/wg0.conf` už služba nepřepisuje.** `wgmanage interface setup` (spouští ho `make install`) do něj
  přidá `PostUp = wg addconf %i /var/lib/wgmanage/wg0.peers`, spravované `[Peer]` sekce přesune do peer souboru a původní
  soubor zálohuje jako `wg0.conf.bak-<datum>`. Zkontroluj, že v `[Interface]` nezůstal žádný `PostUp`, který tam nepatří.
  Nový interface z API vyžaduje `sudo wgmanage interface setup -i <iface>`.
- **CLI pod rootem** (`sudo wgmanage …`) je teď bezpečné; soubory zůstanou uživateli `wgmanage`.
- **Prošlé peery** nejde zapnout bez změny `expires_at`; claim odkazy se zneplatní při rotaci klíčů, vypnutí i smazání.
- **`peers-secrets.yaml`** se při prvním startu převede na formát v2 (AAD). Starší verze ho pak nepřečte – před upgradem si udělej `wgmanage backup`.
- **Staré plaintext tokeny** se převedou na hash a platnost se omezí na 30 dní.
- **`api_key` / `master_secret`** musí mít aspoň 10 různých znaků a žádné mezery (vygenerované klíče to splňují).
- **`smtp.starttls`**: výchozí je povinné TLS; interní relay bez TLS na jiném než localhost hostu vyžaduje `starttls = false`.
- **DNS** může obsahovat search domény (`10.0.0.1, corp.lan`); IPv6 adresy se zónou (`fe80::1%eth0`) se odmítají.
- **Detekce veřejné IP** vyžaduje shodu dvou služeb; když se neshodnou, nastav `public_ip`.
- **Překrývající se AllowedIPs**: pokud se v `peers.yaml` dva aktivní peery překrývají, pozdější z nich se po upgradu
  přestane nastavovat (dřív mu kernel potichu předal adresu toho prvního). Zkontroluj filtr *Konflikt IP* v UI nebo `peer list`.
- **Nečinní peery** se ve výchozím nastavení jen označí (`idle_days = 60`, `idle_action = "mark"`); vypnout je bude jen s `idle_action = "disable"`.
- Přechody z dřívějších verzí: bez domény se místo HTTP používá self-signed TLS, claim funguje přes GET → POST a `/qr.png` už neexistuje.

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

### End-to-end test (VM)

`test/e2e/e2e.sh` otestuje skutečný běh na systému se systemd a WireGuard v kernelu: `make install`,
vytvoření `wg0` přes API, `wgmanage interface setup`, `wg-quick@wg0`, peery přes API i CLI, claim odkazy
(server i klientské klíče), skutečné tunely ze síťových namespace s pingem, disable/enable, rotaci, smazání,
restart služby i `wg-quick`, oprávnění souborů, audit log a SIGTERM. Systém mění, proto ho spouštěj ve VM:

```bash
# Jednorázový QEMU virtuál s Ubuntu 24.04 (hostitel se nemění, disk VM se po testu smaže)
sudo apt install qemu-system-x86 qemu-utils cloud-image-utils openssh-client
make e2e-vm                         # = test/e2e/run-vm.sh; s KVM ~2 min, bez KVM ~5 min
test/e2e/run-vm.sh --keep           # VM nechá běžet: ssh + web UI na https://127.0.0.1:8443
```

V CI běží stejný skript přímo na GitHub runneru (`.github/workflows/e2e.yml`).

## Struktura projektu

```
cmd/wgmanage/main.go        Cobra CLI — serve, peer, token, qr, send, import, interface setup, tls, backup, apikey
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
    confgen.go              Client .conf, peer soubor (wg setconf) a `interface setup` pro root wg0.conf
    ippool.go               ServerIP (alokace adres: store.NextFreeIP)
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
    threema.go              Threema Gateway (E2E přes send_e2e, nebo simple API)
  tls/
    acme.go                 certmagic HTTPS setup + HTTP redirect/challenge
    listeners.go            Sdílený port admin + veřejného listeneru (dispatch podle lokální adresy)
    selfsigned.go           Self-signed certifikát (přegenerování při změně IP, práva klíče)
  i18n/
    i18n.go, messages.go    Překlady serverových textů (claim stránky, e-mail, Threema, .conf)
  web/
    static/index.html       Embedded admin dashboard
    static/i18n.js          Překlady web UI a přepínač jazyka
selinux/
  wgmanage.cil              SELinux modul pro RHEL/Fedora (wg-quick čte data_dir)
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

## Licence

wgmanage je zdarma pro **nekomerční použití** pod licencí [wgmanage License](../LICENSE) (MIT s doplněnou nekomerční podmínkou). Každá kopie a každý fork musí zachovat copyright, text licence a odkaz na původní projekt a uvést, že vychází z wgmanage. Komerční použití je možné jen s písemným svolením autora.
