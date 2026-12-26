# wgmanage

**English** · [Čeština](guide.cs.md) — full documentation. Short overview: [README](../README.md)

WireGuard management tool — single binary, no database, no Docker. Runs as a systemd daemon on a headless Linux server.

## What it does

- Generates WireGuard keys for new users (automatic IP assignment)
- Manages peers: add / disable / delete / edit / rotate keys
- Hands configurations to users: **QR code in the terminal**, **one-time HTTPS link**, **e-mail (SMTP)**, **Threema**
- Web UI admin dashboard — sign in with an API key, no registration
- HTTPS with an automatic Let's Encrypt certificate (ACME), or public IP detection
- Imports existing peers from a running WireGuard (including private keys from client .conf files)
- Degraded mode — the web UI works even when the WireGuard interface is not available
- After a restart it reconciles the kernel state with `peers.yaml` automatically (adds, updates and removes peers)
- An address or network always belongs to one tunnel only: overlapping AllowedIPs are rejected (see below)
- Marks idle peers (no connection for a long time) and optionally disables them
- Peers with their own key: the device generates its keys itself, the server issues a config template without the private key
- UI in five languages (English, Czech, Polish, Spanish, Chinese), English by default; switcher in the web UI and on the one-time link page
- The service never writes a file that root executes: peers go to `data_dir/<iface>.peers` and `wg-quick` loads them with `wg addconf`

## Architecture

```
/var/lib/wgmanage/
  peers.yaml            # declarative peer state (644, git-friendly, no private keys)
  peers-secrets.yaml    # private keys encrypted with AES-256-GCM (600)
  tokens.yaml           # one-time tokens — only a SHA-256 hash, not the link itself (600)
  wg0.peers             # peers for wg-quick in `wg setconf` format — no PostUp/scripts (600)
  certs/                # Let's Encrypt certificates (certmagic) or a self-signed certificate

/etc/wireguard/         # 700 root — wgmanage does not write here
  wg0.conf              # [Interface] + PostUp = wg addconf %i /var/lib/wgmanage/wg0.peers (600 root)
```

**No database.** `peers.yaml` is the source of truth. Editing the file by hand triggers a reconcile through fsnotify
(new peers, changed AllowedIPs/PSK/endpoint, disabling and deleting all reach the kernel).

**Privilege boundary:** `wg0.conf`, which `wg-quick` runs as root (including `PostUp`), is owned by root only and is
created by `sudo wgmanage interface setup`. The service (user `wgmanage`) writes only `wg0.peers`, whose format knows no
commands — a compromised service therefore does not get root. Manually added `[Peer]` sections in `wg0.conf` (e.g.
site-to-site) are left alone and the reconciler does not remove them from the kernel. wgmanage never takes over their
public key: a claim link and adding a peer with its own key both refuse it (`409`), and a peer with such a key in
`peers.yaml` is not configured and is reported as a conflict. wgmanage remembers the keys of manual peers in
`<data_dir>/wg0.foreign`, so it knows them after a restart even when the interface is down. If the interface has not
been running since the service started and the service has never seen the manual peers, a key supplied by a client is
refused (`503`, the claim link stays valid) until the interface comes up. To move a manual peer under wgmanage, remove
it from `wg0.conf` and from the kernel, or use `wgmanage import`. After upgrading from an older version (before manual
peers were protected), compare `<data_dir>/wg0.managed` with the `[Peer]` sections of `wg0.conf`: remove from
`wg0.managed` any manual peer's key that the older version wrote there.

```
┌──────────────────────────────────────────────────┐
│ SERVER                                            │
│  wg-quick@wg0  ←── /etc/wireguard/wg0.conf (root)│
│        └ PostUp: wg addconf ← data_dir/wg0.peers │
│  wgmanage      ←── peers.yaml + peers-secrets    │
│    │                                              │
│    ├── HTTP API  :443 (only through the VPN)      │
│    ├── /claim/:token  (listen_public, HMAC)       │
│    ├── wgctrl (netlink, no subprocess)            │
│    └── certmagic (Let's Encrypt)                  │
│                                                   │
│  UDP :51820  ──  WireGuard data plane             │
└──────────────────────────────────────────────────┘
```

## Installation

```bash
# 1. Dependencies
sudo apt install wireguard wireguard-tools golang-go
# RHEL/Fedora: sudo dnf install wireguard-tools golang make git  (see RHEL, Fedora below)

# 2. Build
git clone https://github.com/LivingLegendcz/wgmanage && cd wgmanage
make build

# 3. Install
sudo make install
# → /usr/local/bin/wgmanage
# → /etc/wgmanage/config.toml  (from config.example.toml)
# → /var/lib/wgmanage/
# → /etc/systemd/system/wgmanage.service
# → SELinux module wgmanage (only with SELinux enabled)

# 4. Configure
sudo wgmanage apikey generate-secret   # → master_secret into config.toml
sudo wgmanage apikey generate          # → api_key into config.toml
sudo nano /etc/wgmanage/config.toml

# 5. Start
sudo systemctl enable --now wgmanage      # an existing WireGuard is imported on the first start
sudo wgmanage interface setup             # wg0.conf loads the peers from /var/lib/wgmanage/wg0.peers
sudo systemctl enable --now wg-quick@wg0
```

A new interface created through the API (`POST /api/v1/interfaces`) needs root once:
`sudo wgmanage interface setup -i wg1 && sudo systemctl enable --now wg-quick@wg1` (the API response contains the command).

### RHEL, Fedora, Rocky, Alma (SELinux, firewalld)

**SELinux.** Here `wg-quick` runs in the `wireguard_t` domain. It is not allowed to read the peer file
`/var/lib/wgmanage/wg0.peers` (600, owned by `wgmanage`), so `PostUp = wg addconf …` ends with `fopen: Permission denied`
and `wg-quick@wg0` does not start. The audit log then shows `denied { dac_read_search }` for `comm="wg"`. With SELinux
enabled, `sudo make install` therefore installs the module [`selinux/wgmanage.cil`](../selinux/wgmanage.cil):

- `data_dir` gets its own type `wgmanage_var_lib_t` (the labelling of `/var/lib/wgmanage(/.*)?` is part of the module),
- `wireguard_t` may only read this directory, the rest of `/var/lib` stays closed to it,
- the rules for `wireguard_t` are in an `optional` block: on a system without a WireGuard policy the module installs but allows nothing.

```bash
sudo semodule -i selinux/wgmanage.cil && sudo restorecon -R /var/lib/wgmanage   # manual install (make install does this)
semodule -l | grep wgmanage
ls -Z /var/lib/wgmanage/wg0.peers                   # …:wgmanage_var_lib_t:s0
sudo ausearch -m avc -ts recent -c wg               # no denials
```

A different `data_dir` needs the same labelling: `sudo semanage fcontext -a -e /var/lib/wgmanage /srv/wgmanage && sudo restorecon -R /srv/wgmanage`.

**firewalld.** Set up NAT and forwarding in firewalld and leave `nat_interface` empty (iptables rules from `PostUp` would
live outside firewalld). Give `wg0` a zone of its own. Do not put it into `public` with forwarding: firewalld forwards
between all interfaces of a zone, so devices outside could then open connections into the VPN. The admin UI on
`10.10.0.1:443` is allowed only for admin peers, and the way to the internet is a policy:

```bash
sudo firewall-cmd --permanent --add-service=wireguard          # UDP 51820 (in public)
sudo firewall-cmd --permanent --add-masquerade                 # clients with AllowedIPs 0.0.0.0/0 out to the internet
sudo firewall-cmd --permanent --new-zone=wireguard
sudo firewall-cmd --permanent --zone=wireguard --change-interface=wg0
sudo firewall-cmd --permanent --zone=wireguard --add-forward   # peers reach each other
sudo firewall-cmd --permanent --zone=wireguard --add-service=ssh   # SSH over the VPN too (your port, if not 22)
sudo firewall-cmd --permanent --zone=wireguard --add-rich-rule='rule family=ipv4 source address=10.10.0.2/32 destination address=10.10.0.1/32 port port=443 protocol=tcp accept'
sudo firewall-cmd --permanent --new-policy=wireguard-out
sudo firewall-cmd --permanent --policy=wireguard-out --add-ingress-zone=wireguard
sudo firewall-cmd --permanent --policy=wireguard-out --add-egress-zone=public
sudo firewall-cmd --permanent --policy=wireguard-out --set-target=ACCEPT
for n in 10.0.0.0/8 100.64.0.0/10 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16; do
  sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule="rule family=ipv4 destination address=$n reject"
done                                                           # the internet, not local networks of the server
sudo firewall-cmd --reload
```

The new zone offers the VPN only what you add to it: SSH and anything else the server should serve to peers. Keep a
second SSH session open while you change zones. The reject rules keep peers out of private networks the server is
connected to; for a network a client should reach through the VPN, add an accept rule with `priority=-1` and that
client's address as the source. When `wg0` already shares a zone with the outside, the firewall check in the panel
offers commands that copy the services, ports, protocols and rich rules of that zone and let each client reach the
networks it routes. They do not copy the zone's target: if the old zone is `trusted` or has target `ACCEPT`, add to the
new zone what the VPN needs from the server. Keep the rich rules in line with `allowed_admin_cidrs`. firewalld 0.9 or newer (RHEL 8.6+, RHEL 9). Each `--add-ingress-zone`
and `--add-egress-zone` needs a command of its own. If NetworkManager manages `wg0` (`nmcli device` shows a connection
for it), set the zone there instead: `sudo nmcli connection modify <connection> connection.zone wireguard`.

**sudo.** `secure_path` does not contain `/usr/local/bin`; run the CLI under sudo with the full path: `sudo /usr/local/bin/wgmanage …`.

## Configuration

```toml
# /etc/wgmanage/config.toml

[server]
domain        = "vpn.example.com"   # domain name for Let's Encrypt
                                    # if not set, public_ip or auto-detection is used
# public_ip   = "1.2.3.4"          # explicit public IP (optional)
acme_email    = "admin@example.com"
listen_http   = ":80"               # ACME challenge + redirect to HTTPS
listen_https  = "10.10.0.1:443"     # admin UI + API, bound to the WG IP only — not reachable from the internet
listen_public = ":443"              # only /claim/* for new users without VPN (may share the port with listen_https)
# insecure_http = false             # true = plain HTTP without a domain (development only!)
data_dir      = "/var/lib/wgmanage"
master_secret = "hex64..."          # wgmanage apikey generate-secret  (REQUIRED)
language      = "en"                # en | cs | pl | es | zh: claim pages, e-mail/Threema, .conf comments (see Languages)

[auth]
api_key = "hex64..."                # wgmanage apikey generate  (REQUIRED)
allowed_admin_cidrs = ["10.10.0.2/32"]  # RECOMMENDED: admin peers only; empty = the admin API is open to anyone reaching listen_https (including all VPN clients)

[wireguard]
config_dir        = "/etc/wireguard"
monitor_interval  = "30s"
default_token_ttl = "24h"           # 1h–720h, also used for e-mail and Threema
nat_interface     = "eth0"          # MASQUERADE in a wg0.conf NEWLY created by `sudo wgmanage interface setup` (empty = no NAT)
idle_days         = 60              # a peer without a connection for this many days is idle (0 = off)
idle_action       = "mark"          # "mark" = only mark in the UI/CLI, "disable" = also disable automatically

[smtp]
# Gmail: get an App password at myaccount.google.com/apppasswords (requires 2FA)
host     = "smtp.gmail.com"
port     = 587
user     = "you@gmail.com"
password = "xxxx xxxx xxxx xxxx"
from     = "WireGuard VPN <you@gmail.com>"
# starttls = false  # only for an internal relay without TLS (e.g. port 25); default: TLS required (465 = implicit TLS), without TLS only a relay on localhost
attach_config = false  # true = attach the .conf and QR (they contain the private key) — default is the link only

[threema]
# Threema Gateway: sign up at gateway.threema.ch
gateway_id  = "*MYGATE1"   # starts with *
api_secret  = "..."
private_key = "hex64..."   # E2E gateway ID: messages are end-to-end encrypted (send_e2e); without the key the gateway operator can read the link

[log]
level  = "info"   # debug | info | warn | error
format = "json"   # json | text (text is easier to read during development)
```

### Determining the server's public address

The address is used in claim URLs and as the WireGuard endpoint in client configs.

| Configuration | Result |
|---|---|
| `domain = "vpn.example.com"` | `https://vpn.example.com/claim/...` (Let's Encrypt) |
| `public_ip = "1.2.3.4"` | `https://1.2.3.4[:PORT]/claim/...` (self-signed certificate, fingerprint: `wgmanage tls fingerprint`) |
| Nothing set | Auto-detection via 3 services; only an address at least 2 of them agree on is used (otherwise set `public_ip`) |

The port in the link comes from `listen_public` if set, otherwise from `listen_https`.
Without a domain the server uses a self-signed certificate stored in `data_dir/certs/` (a stable fingerprint across
restarts, regenerated when the public IP changes); plain HTTP only with `insecure_http = true` (together with a public
`listen_public` the server refuses to start, private keys would cross the internet unencrypted). End users cannot verify
a fingerprint, so a domain is recommended for claim links from the internet.

### Public claim links (`listen_public`)

`listen_https` typically listens on the VPN address only, so a new user without VPN could not open their link.
`listen_public` serves **only** `/claim/*`, `/assets/*` (styles and scripts of the claim page, no directory listing) and `/healthz` – neither the admin API nor the web UI is on it.
`listen_public = ":443"` together with `listen_https = "10.10.0.1:443"` also works on cloud VMs behind NAT: wgmanage
opens one socket on `:443` and answers requests to 10.10.0.1 with the admin interface, all others with claim pages only.
Without `listen_public` and with a private `listen_https` the server warns at startup that links will not be reachable from the internet.

### Recommended deployment: only claim links on the internet

The admin interface belongs inside the VPN; only the one-time links for new users face the internet.

```toml
[server]
domain        = "vpn.example.com"   # Let's Encrypt, users do not have to check a certificate fingerprint
listen_http   = ":80"               # only the ACME challenge and the redirect to HTTPS
listen_https  = "10.10.0.1:443"     # admin UI and API on the VPN address only
listen_public = ":443"              # from the internet only /claim/*, /assets/* and /healthz

[auth]
allowed_admin_cidrs = ["10.10.0.0/24"]   # admin only from VPN source addresses
```

- **Admin only from the VPN.** Keep `listen_https` on the VPN address and set `allowed_admin_cidrs` to the VPN subnet (or just the administrators' addresses). Linux accepts a packet for 10.10.0.1 on any interface, so a neighbour on the same network (in a cloud, even another customer in the same subnet) could otherwise reach the admin from outside the VPN. The allowlist checks the source address, which WireGuard enforces per peer. If `listen_https` does not listen on a private address, the server warns at startup that the admin may be reachable from the internet.
- **Firewall.** Open only 80/tcp, 443/tcp and the WireGuard UDP port to the internet.
- **Limits.** A link the server knows (valid, used or expired) has only its own limit of 30 requests per minute and does not count against per-client limits. A flood of made-up links from any botnet or IPv6 range therefore cannot block a real user, and a user with a used link gets the "This link is no longer valid" page. Made-up links are limited to 60 requests per minute per IPv6 /48 (IPv4: per address), 20 per IPv4 address or IPv6 /64 and 600 per minute in total. The limit tables are capped at 100,000 clients, so an attack from a huge range cannot exhaust memory. A link is single-use, random and time-limited (`default_token_ttl`), it cannot be guessed.
- **fail2ban.** `contrib/fail2ban/` contains a filter and a jail. They catch failed admin sign-ins, allowlist rejections and summaries of dropped security messages, in both log formats. Copy them to `/etc/fail2ban/filter.d/` and `/etc/fail2ban/jail.d/` and run `systemctl reload fail2ban`. Check with: `fail2ban-regex systemd-journal[journalmatch='_SYSTEMD_UNIT=wgmanage.service'] /etc/fail2ban/filter.d/wgmanage.conf`. Security messages have their own budget: the first message of each source in a 10 s window is always written, at most 10 more per source and 1000 in total, and every source with dropped messages gets a summary line with its IP. A large address range counts as one source (IPv6 at most 16 /64 networks per /48 and 16 /48 per /32, IPv4 likewise /24 and /16), so even the holder of a large IPv6 range cannot hide another client's messages. fail2ban bans single addresses, while an attacker with IPv6 can rotate addresses within their /64 and never reach `maxretry`. The admin is inside the VPN, though, where each peer has a single address. Anyone who exposes the admin anyway can ban a whole /64 in the action (an nftables set with `flags interval` and a /64 mask).
- **Reverse proxy (optional).** wgmanage needs no proxy. If you put one in front anyway (nginx, Caddy, HAProxy), set `trusted_proxies` to its address. Otherwise all clients look like the proxy and the limits, the allowlist and fail2ban stop working. wgmanage then trusts `X-Forwarded-For` only from these addresses and takes the rightmost address that is not a trusted proxy, so values sent by the client itself are ignored. The proxy must append the client address to the header (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, Caddy does it by itself). Do not route the admin interface through the proxy, send only `/claim/`, `/assets/` and `/healthz` to it. List only proxy addresses: for a wide or public range the server warns at startup, because every address in it could set the client IP itself.

```toml
[server]
listen_public   = "127.0.0.1:8443"   # proxy on the same machine
trusted_proxies = ["127.0.0.1", "::1"]
```

At startup wgmanage automatically fixes placeholder endpoints in `peers.yaml` (set during import) to the real address.

## Installing on a server with an existing WireGuard

If WireGuard is already running with existing peers, wgmanage imports them automatically on its **first start** — no manual configuration needed:

```
1. Detects an empty peers.yaml
2. Reads the server private key from the kernel → stores it encrypted in peers-secrets.yaml
3. Reads the subnet, server address, DNS (including search domains) and the Endpoint/PersistentKeepalive of site-to-site peers from /etc/wireguard/wg0.conf
4. Searches /etc/wireguard/ and /etc/wireguard/clients/ for client .conf files
5. If it finds a client.conf with a private key → full import (configs can be issued right away)
6. Other peers → import without the key (visible and monitored, the key cannot be recovered)
```

Manual import / refresh:
```bash
sudo wgmanage import [--endpoint vpn.example.com]   # the port comes from each interface's ListenPort
sudo wgmanage interface setup                       # converts wg0.conf to load wg0.peers
```

Renaming imported peers:
```bash
wgmanage peer patch --peer <uuid> --interface wg0 --name "martin-laptop"
```

## CLI

The CLI can be run with `sudo`: files it writes get the owner of the data directory (user `wgmanage`), so the running
service can still read them. Root-owned files left by older versions are repaired when the CLI runs as root.
The running service updates the kernel (it watches `peers.yaml`).

```bash
# Peer management
wgmanage peer list    [--interface wg0]
wgmanage peer add     --name "martin-laptop" --interface wg0 [--notes "..."] [--public-key <base64>] \
                      [--route-mode full|full_nokill|full_lan|split|custom] [--routes 192.168.1.0/24]
wgmanage peer route-modes                             # route modes and how they behave
wgmanage peer template --peer <uuid> --interface wg0   # .conf template for a peer with its own key
wgmanage peer patch   --peer <uuid> --interface wg0 --name "new name" [--route-mode split --routes ...]
wgmanage peer disable --peer <uuid> --interface wg0
wgmanage peer enable  --peer <uuid> --interface wg0
wgmanage peer delete  --peer <uuid> --interface wg0

# Handing out configs
wgmanage qr           --peer <uuid> --interface wg0   # QR code in the terminal (ASCII)
wgmanage token create --peer <uuid> --ttl 24          # one-time HTTPS link
wgmanage send email   --peer <uuid> --to user@example.com

# Import from a running WireGuard and wg-quick setup (root)
wgmanage import [--endpoint vpn.example.com]
wgmanage interface setup [-i wg0]
wgmanage tls fingerprint                              # fingerprint of the self-signed certificate

# Audit log
wgmanage audit tail [-n 50] [--json]                # latest changes (who, from where, what)
wgmanage audit verify [--file backup/audit.jsonl]   # verifies the hash chain (rotated files too)
wgmanage audit verify --from-journal                # also verifies the log was not truncated (seq and hash from the journal)

# Backup and keys
wgmanage backup --out backup-$(date +%Y%m%d).zip
wgmanage apikey generate         # new API key for the web UI / REST API
wgmanage apikey generate-secret  # new master_secret for encrypting keys
```

## REST API

All admin endpoints require: `Authorization: Bearer <api_key>`

```
# Interfaces
GET    /api/v1/interfaces
POST   /api/v1/interfaces
GET    /api/v1/interfaces/{iface}
PATCH  /api/v1/interfaces/{iface}                  # dns, route_mode, routes (default client routing)
GET    /api/v1/interfaces/{iface}/status           # live stats from the kernel
GET    /api/v1/interfaces/{iface}/network          # peers and services with their state (?check=1 = test the services now)
GET    /api/v1/interfaces/{iface}/firewall         # firewall check, only for this interface
POST   /api/v1/interfaces/{iface}/services         # add a service (name, type, peer_id, address, ports)
PATCH  /api/v1/interfaces/{iface}/services/{id}    # edit / delete a service
DELETE /api/v1/interfaces/{iface}/services/{id}

# Peers
GET    /api/v1/interfaces/{iface}/peers
POST   /api/v1/interfaces/{iface}/peers            # add (auto IP, auto keys; with "public_key" = client's own key; route_mode, routes, dns)
GET    /api/v1/interfaces/{iface}/peers/{id}
PATCH  /api/v1/interfaces/{iface}/peers/{id}       # name, notes, expires_at, enabled, route_mode, routes, dns (null = the interface's), device
DELETE /api/v1/interfaces/{iface}/peers/{id}
POST   /api/v1/interfaces/{iface}/peers/{id}/enable
POST   /api/v1/interfaces/{iface}/peers/{id}/disable
POST   /api/v1/interfaces/{iface}/peers/{id}/rotate-keys  # new key pair
GET    /api/v1/interfaces/{iface}/peers/{id}/config       # download the .conf (admin)

# Distribution
POST   /api/v1/interfaces/{iface}/peers/{id}/send/email    # send by e-mail
POST   /api/v1/interfaces/{iface}/peers/{id}/send/threema  # send via Threema
POST   /api/v1/interfaces/{iface}/peers/{id}/tokens        # create a claim token
GET    /api/v1/interfaces/{iface}/peers/{id}/tokens
DELETE /api/v1/tokens/{id}                                 # revoke a token (ID from create/list)

# System
GET    /api/v1/route-modes[?lang=cs]  # route modes with an explanation of their behaviour
GET    /api/v1/audit?limit=200   # audit log (newest first) + chain verification result
GET    /api/v1/backup    # ZIP backup (peers.yaml + peers-secrets.yaml + audit.jsonl)
GET    /healthz          # liveness check (no auth)
```

Public endpoints (no auth, HMAC-protected tokens, rate-limited; `?lang=` picks the page language):
```
GET  /claim/{token}           # confirmation page (no secret data, link previews do not burn the token)
POST /claim/{token}/pubkey    # browser-generated keys: accepts only the public key, burns the token, returns the config without the private key
POST /claim/{token}           # fallback: burns the token and returns the QR code + config with the server-generated key
GET  /claim/{token}/download  # direct .conf download for scripts (single use — the token is invalidated)
```

## Web UI

Available at `https://10.10.0.1` (through the VPN tunnel). Sign in with the API key — it is kept in `sessionStorage` (valid until the tab is closed).

| Feature | Description |
|---|---|
| Peer table | Live online/offline status, validity, RX/TX, key indicator |
| Add peer | Name, notes, validity, route mode with an explanation of its behaviour, DNS |
| Edit peer | Rename, edit notes, change validity, route mode and DNS (the device then needs a new configuration), rotate keys |
| Link | One-time HTTPS claim link (24 h) — the user generates the keys in the browser, then scans the QR code or downloads the `.conf` |
| Audit log | Tab with all changes and the state of the hash chain |
| E-mail | Send the claim link by e-mail (`.conf` + QR only with `attach_config = true`) |
| Threema | Send the claim link to the user's Threema ID |
| Disable / Delete | Immediate disconnect from the kernel, irreversible deletion of keys |
| Backup | Download a ZIP with all data |
| Language | English / Czech / Polish / Spanish / Chinese switcher (see [Languages](#languages)) |

## Languages

wgmanage speaks English (default), Czech, Polish, Spanish and Chinese.

- **Web UI:** the language switcher is in the top bar and on the sign-in screen. The choice is remembered in the browser (`localStorage`); without one the UI is in English. Number and date formats follow the language.
- **One-time link page:** the language comes from `server.language` in `config.toml` (default `en`). The user can switch it on the page (the links at the top add `?lang=cs` etc.); this does not use up the link.
- **E-mail and Threema messages, comments in the generated `.conf`, route mode descriptions in the CLI:** in the `server.language` language. The web UI loads the route mode descriptions in its own language (`GET /api/v1/route-modes?lang=cs`).
- **CLI, logs and API error messages** are in English.

Translations live in `internal/web/static/i18n.js` (web UI) and `internal/i18n/` (server-side texts; route modes in `internal/model/routes_i18n.go`). Tests check that every text exists in every language. To add a language, add a new block to both catalogs.

## Client traffic routing (route mode)

The mode decides the `AllowedIPs` line in the client config, i.e. what the client sends into the tunnel. Nothing changes on the server.
The default mode is set on the interface (when creating it, or later with the API), each peer can override it.
A change applies to newly downloaded configs: anyone who already has a `.conf` must download a new one.

| Mode | AllowedIPs | Behaviour |
|---|---|---|
| `full` (default) | `0.0.0.0/0, ::/0` | Everything through the VPN. Windows turns on the kill switch ("Block untunneled traffic"), which also blocks the LAN. |
| `full_nokill` | `0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1` | Everything through the VPN, but without the kill switch: the LAN stays reachable, traffic goes direct once the tunnel is off. |
| `full_lan` | internet without private ranges | Internet through the VPN; 10/8, 172.16/12, 192.168/16, link-local and multicast direct. The VPN subnet and listed networks always go through the VPN. |
| `split` | VPN subnet + networks | Only the VPN, networks set on the interface and the peer, and networks behind other peers (site-to-site). Internet direct. |
| `custom` | exactly the peer's `routes` | Only the listed networks. |

The detailed description (connection loss, platforms, NAT, DNS) is shown by the web UI next to the mode choice and by
`wgmanage peer route-modes`; the mode is also written as a comment into the generated `.conf`.
The full modes (`full*`) need NAT on the server (`nat_interface`). Android has a real kill switch in the system
(Always-on VPN + Block connections without VPN).

## Security

### Keys generated in the browser

The claim page generates an X25519 key pair right in the user's browser (WebCrypto, with a JS fallback). Only the public key is sent to the server; the server creates a new preshared key for it and returns the config with a placeholder instead of the private key. The browser fills it in, renders the QR code and offers the file for download. The server never sees the private key, `peers-secrets.yaml` keeps only the PSK and the peer is marked *on client* in the UI. A server breach therefore does not leak the clients' keys.

Such peers cannot be sent by e-mail/Threema with the config attached (the server cannot build it); a new link always works, though, and the user creates new keys with it. If the server has the private key (peers created earlier), the claim page also offers the original path as a fallback.

### Peers with their own key

A device that creates its keys itself (a router, a company laptop: `wg genkey | tee priv | wg pubkey`) is added with
just its public key: in the web UI in the *Add peer* panel under *Own public key*, in the CLI with `peer add --public-key …`,
through the API with `POST …/peers` and `"public_key"`. The server stores only the PSK. It then issues the config as a
template (web UI *.conf template*, `wgmanage peer template`, `GET …/config`): it is complete except for the `PrivateKey`
line, which holds the placeholder
`<PASTE-THE-DEVICE-PRIVATE-KEY-HERE>`. Until the user replaces it, `wg-quick` refuses the config.

To type the values into the device by hand (e.g. a UniFi router), no file is needed: the web UI shows them right after
the peer is added and later in *Detail* under *Show the values*, each with a copy button. The preshared key is hidden
until you click. Every opening is written to the audit log as `peer.config_export`.

### Overlapping AllowedIPs

WireGuard does not report overlaps: the same address set on a second peer silently "moves" to it and disappears from
the first tunnel, an overlapping network takes over part of the traffic. wgmanage therefore allows each address and
network for one active peer only:

- automatic IP assignment also skips addresses inside networks that some peer already routes (e.g. a site-to-site peer's `10.10.0.64/26`);
- enabling a disabled peer whose address another peer uses in the meantime is refused (API `409`, CLI error);
- when an overlap appears through manual editing of `peers.yaml` or through an import, the peer listed earlier in the file gets the address.
  The later one is not configured in the kernel or in `wg0.peers`, it has an *IP conflict* tag in the UI (filter *IP conflict*),
  the status `IP conflict` in `peer list`, and the reconcile logs it. Hand-written `[Peer]` sections in `wg0.conf` always win.

### Idle peers

The monitor stores each peer's last handshake in `data_dir/activity.yaml` (the kernel forgets it on restart).
An active peer that has not connected for `idle_days` days (or never since it was created) is *idle*: a tag and a filter
in the UI, a status in `peer list`. With `idle_action = "disable"` the monitor also disables it (as on expiry: it leaves
the kernel, its links stop working, `peer.auto_disable` in the audit log). After an upgrade the count starts at the first
start of the new version, so old peers do not become idle right away. While the interface is down, the monitor disables nobody as idle.

### Network: devices, services, firewall

The **Network** tab shows what is in the VPN and whether the server's firewall lets it work.

- **Devices.** Every peer with its state and a type you pick (phone, router, …). Peers that were added to WireGuard by hand are listed too.
- **Services.** Things behind a peer, for example a printer behind a router that forwards port 9100.
  A service can have several TCP ports (`9100, 515`); each is checked separately. The row shows every port, failed ones first; the (i) explains what is wrong and why. wgmanage cannot see the
  forwarding in the router, so you add them. While the tab is open, the server opens the TCP port at most once a minute and closes it again
  without sending anything (a printer would print it). The address must be routed to the peer, and the server checks it only when
  its own route to it leads through WireGuard ("not routed" otherwise), so nothing outside the VPN can be contacted.
- **Firewall.** Read-only answers for this interface: is the WireGuard port open, do peers reach each other, the internet and the services,
  and who can open the panel (the firewall and `allowed_admin_cidrs` together), and that nothing from outside can open a connection into the VPN.
  Allowed and blocked items have their own tables; what needs attention comes first.
  A service has one state for all its ports, the (i) lists them.
  With firewalld, a blocked item shows the commands that allow it.
  Rules that do not concern the VPN never leave the server process.

States look the same in the whole panel: ✓ works, ✕ does not work, ! is worth a check, – is inactive or unknown. The (i) next to a state explains it.

The check reads nftables over netlink (firewalld, ufw and iptables-nft all use it) and works out what happens to a packet. It needs only
`CAP_NET_ADMIN`, which the service has already. Rules of the old iptables-legacy cannot be read; the panel then says that it cannot tell.
A firewall in front of the server (at the hosting provider) is not visible to it either.

### Audit log

Every change through the API, the CLI and claim links (create, edit, enable/disable, delete, key rotation, config export, sending, link creation/revocation, backup, failed sign-in) is written to `data_dir/audit.jsonl`: who (`api-key`, `cli:<user>`, `claim-link`), from where (IP, request ID), what and with which outcome. Keys, tokens and configs never reach the log. Each entry contains an HMAC‑SHA256 (key derived from `master_secret`) chained to the previous entry, so changed, deleted or reordered entries are detected (`wgmanage audit verify`, the tab in the UI). Entries also go to journald (`journalctl -u wgmanage | grep audit`), including `seq` and `hash`.

The log is rotated by size: at 8 MiB `audit.jsonl` moves to `audit.jsonl.1` (older ones to `.2` … `.4`, the oldest is deleted), so it never takes more than about 40 MiB. The chain continues across files and `audit verify` checks them all. Deleting the last entries does not break the chain. A comparison with the journal, which lives outside the data directory, reveals it: just run `sudo wgmanage audit verify --from-journal` (it takes the `seq` and `hash` of the last entry from the journal of the `wgmanage` unit). By hand: `journalctl -u wgmanage -o cat -g '^\{"time":"[^"]*","level":"INFO","msg":"audit",' | tail -n 1` (for `log.format = "text"` use `-g '^time=\S+ level=INFO msg=audit '`; the pattern must be anchored to the start of the line, otherwise even an HTTP request path could forge it) and then `wgmanage audit verify --expect-seq <seq> --expect-hash <hash>`. Rotated files must be at least as large as the rotation limit, so `verify` also detects deleting older history and splitting the rest into smaller files. Every rotation is written to the journal (`audit: rotated` with `next_seq`). Every logged value is truncated to 1 KiB (the HTTP request path and method even more), so no line comes close to the limit at which journald splits it, and an audit entry in the journal cannot be forged. `--from-journal` also reads the journal as JSON and skips split lines (`_LINE_BREAK`) and their continuations. The service samples request-driven lines itself: the access log at most 50 lines per 10 s, security messages (failed sign-ins, allowlist rejections) have their own budget (see [Recommended deployment](#recommended-deployment-only-claim-links-on-the-internet)): the first message of each source is always written, at most 10 more per 10 s per source and 1000 in total, and every source with dropped messages gets a summary line with its IP. Flooding the access log therefore cannot hide failed sign-ins from fail2ban, and one source cannot push out another's messages. `wgmanage.service` also turns off the journald rate limit (`LogRateLimitIntervalSec=0`), so a request flood cannot make journald drop audit lines too. If journald still dropped messages of the service after the last audit entry, `--from-journal` fails. This protection needs **systemd 240 or newer**: older versions ignore `LogRateLimitIntervalSec` in the unit and may not write the dropped-messages notice in a way `--from-journal` finds (`systemctl --version` shows the version). `verify` accepts only lines exactly in the form wgmanage wrote them: a log saved in an editor or moved through Windows (CRLF, BOM) does not pass.

| Layer | Mechanism |
|---|---|
| Private keys | AES-256-GCM, key from HKDF(master_secret), AAD = entry ID + field (encrypted keys cannot be swapped between peers), plaintext only in RAM |
| API auth | Bearer token, `subtle.ConstantTimeCompare` (protection against timing attacks) |
| Network isolation | The management UI binds to the VPN IP (10.10.0.1), not reachable from the internet |
| IP allowlist | Optional CIDR restriction of access to the admin API |
| Claim tokens | HMAC-SHA256 + nonce, single use (QR and file only in one POST response), TTL 1 h–30 days, only a SHA-256 hash on disk, masked in logs; key rotation, disabling, expiry and deleting the peer invalidate issued links |
| WG config | Validation of the interface name, DNS, endpoint and peer name, IPv6 zones (`%…`) rejected; every value is checked for control characters, `#`, `[`, `%` right before writing; fuzz tests |
| Root/service boundary | The service writes only `data_dir/<iface>.peers` (`wg setconf` format, no hooks); `wg0.conf` is owned by root, `/etc/wireguard` is 700 |
| SELinux (RHEL/Fedora) | Module `wgmanage`: `wg-quick` (`wireguard_t`) may read only `data_dir` (`wgmanage_var_lib_t`), nothing else in `/var/lib` |
| Expiry | An expired peer does not get into the kernel or `wg0.peers`, cannot be enabled again and its links do not work (even when the interface is down) |
| HTTP server | Timeouts (slowloris), 64 KB body limit, graceful shutdown on SIGTERM, `X-Forwarded-For` ignored |
| Files | Atomic write (tmp + fsync + rename + fsync of the directory), `peers-secrets.yaml` mode 600, when run as root the owner = owner of data_dir |
| In-process safety | `sync.Mutex` + flock — concurrent requests cannot get the same IP |
| Key rotation | `rotate-keys` checks the peer first and restores the original key on failure |
| systemd | `CAP_NET_ADMIN` (not root), `ProtectSystem=strict`, `NoNewPrivileges=true`, seccomp `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, `MemoryDenyWriteExecute`, `Protect*` (check `systemd-analyze security wgmanage`) |
| Web UI / claim | CSP without `unsafe-inline` (`script-src 'self'; style-src 'self'`), no inline scripts, styles or `onclick` |
| CI | GitHub Actions: build, `go vet`, tests with `-race`, gofmt, staticcheck, govulncheck, systemd unit check; Dependabot. A weekly govulncheck of main runs outside GitHub Actions |
| Rate limiting | Sliding window; 200 req/min (admin), 20 req/min (/claim) per IPv4 address or IPv6 /64, 60 req/min (/claim) per IPv6 /48 and globally 600 req/min for unknown links; a known link only 30 req/min per link; tables capped at 100,000 clients |
| Sign-in audit | Failed authentication and allowlist rejections are logged with the IP (for fail2ban), with their own budget per source so that floods of other requests cannot hide them; filter and jail in `contrib/fail2ban/` |
| Input validation | Name: max 64 characters; subnet: CIDR max /16, no overlap with another interface; port: unique; endpoint: hostname/IP + port; DNS: IP + search domains |
| Configuration | `api_key` and `master_secret` required (min. 32 characters, at least 10 distinct characters, no whitespace), a missing file is an error |
| IP detection | Agreement of at least two of three services, public addresses only |
| Threema | With `private_key` end-to-end encryption (NaCl box), otherwise a warning at startup |

## What happens after a restart

```
1. systemd starts wg-quick@wg0
   → loads /etc/wireguard/wg0.conf, PostUp `wg addconf` loads the peers from data_dir/wg0.peers → the tunnel is up

2. systemd starts wgmanage (After=wg-quick@wg0)
   → detects the public IP (in parallel, max 4 s timeout)
   → fixes placeholder endpoints in peers.yaml to the real address
   → auto-import if peers.yaml is empty (see above)
   → loads peers.yaml, looks up the private keys in peers-secrets.yaml
   → converts old tokens (plaintext → hash) and peers-secrets.yaml to format v2 (AAD)
   → wgctrl: compares the declared state with the kernel → adds, updates (AllowedIPs, PSK, keepalive, endpoint) and removes peers
   → writes data_dir/wg0.peers (active peers only; does not write /etc/wireguard)
   → starts the fsnotify watcher on data_dir/peers.yaml (manual edit = auto-reconcile within 500 ms)
   → starts the HTTP server + the monitoring goroutine (every 30 s: stats, expiry checks even with the interface down)

3. If wgctrl is not available (missing CAP_NET_ADMIN or interface down)
   → degraded mode: the server starts, the web UI works, WG sync is paused
   → the kernel catches up on the next reconcile (restart or file change)
```

## Upgrading from an older version (UPGRADING)

```bash
sudo systemctl stop wgmanage
sudo make install                 # chown -R /var/lib/wgmanage, /etc/wireguard back to 700 root, wgmanage interface setup
sudo systemctl start wgmanage
sudo systemctl restart wg-quick@wg0   # loads the peers from /var/lib/wgmanage/wg0.peers
```

Changes that may need attention:

- **The UI is in English by default.** Set `server.language` (e.g. `"cs"`) for the claim pages, e-mails and `.conf` comments; each admin picks the web UI language in the top bar. The CLI is in English.
- **The service no longer rewrites `/etc/wireguard/wg0.conf`.** `wgmanage interface setup` (run by `make install`) adds
  `PostUp = wg addconf %i /var/lib/wgmanage/wg0.peers` to it, moves the managed `[Peer]` sections to the peer file and backs
  up the original as `wg0.conf.bak-<date>`. Check that no `PostUp` that does not belong there stayed in `[Interface]`.
  A new interface from the API needs `sudo wgmanage interface setup -i <iface>`.
- **The CLI as root** (`sudo wgmanage …`) is now safe; files stay owned by the `wgmanage` user.
- **Expired peers** cannot be enabled without changing `expires_at`; claim links are invalidated on key rotation, disabling and deletion.
- **`peers-secrets.yaml`** is converted to format v2 (AAD) on the first start. Older versions cannot read it afterwards – run `wgmanage backup` before upgrading.
- **Old plaintext tokens** are converted to hashes and their validity is capped at 30 days.
- **`api_key` / `master_secret`** must have at least 10 distinct characters and no whitespace (generated keys comply).
- **`smtp.starttls`**: TLS is required by default; an internal relay without TLS on a host other than localhost needs `starttls = false`.
- **DNS** may contain search domains (`10.0.0.1, corp.lan`); IPv6 addresses with a zone (`fe80::1%eth0`) are rejected.
- **Public IP detection** needs two services to agree; if they do not, set `public_ip`.
- **Overlapping AllowedIPs**: if two active peers in `peers.yaml` overlap, the later one stops being configured after the
  upgrade (previously the kernel silently gave it the first one's address). Check the *IP conflict* filter in the UI or `peer list`.
- **Idle peers** are only marked by default (`idle_days = 60`, `idle_action = "mark"`); they are disabled only with `idle_action = "disable"`.
- Transitions from earlier versions: without a domain self-signed TLS is used instead of HTTP, claiming works via GET → POST and `/qr.png` no longer exists.

## Development and testing

```bash
# Build + tests
make build
make test   # unit + integration + robot tests

# Local server without the WG kernel (degraded mode)
mkdir -p /tmp/wgtest
./build/wgmanage apikey generate-secret
./build/wgmanage apikey generate

cat > /tmp/wgtest/config.toml << 'EOF'
[server]
listen_https  = "127.0.0.1:18443"
insecure_http = true
data_dir      = "/tmp/wgtest"
master_secret = "<from generate-secret>"
[auth]
api_key = "<from generate>"
[wireguard]
config_dir = "/tmp/wgtest"
[log]
level = "info"
format = "text"
EOF

./build/wgmanage serve --config /tmp/wgtest/config.toml
# Web UI: http://127.0.0.1:18443/
# API key: the value from generate above
```

### End-to-end test (VM)

`test/e2e/e2e.sh` tests a real run on a system with systemd and WireGuard in the kernel: `make install`,
creating `wg0` through the API, `wgmanage interface setup`, `wg-quick@wg0`, peers through the API and the CLI, claim links
(server and client keys), real tunnels from network namespaces with ping, disable/enable, rotation, deletion,
restarting the service and `wg-quick`, file permissions, the audit log and SIGTERM. It changes the system, so run it in a VM:

```bash
# Throwaway QEMU VM with Ubuntu 24.04 (the host is not changed, the VM disk is deleted after the test)
sudo apt install qemu-system-x86 qemu-utils cloud-image-utils openssh-client
make e2e-vm                         # = test/e2e/run-vm.sh; ~2 min with KVM, ~5 min without
test/e2e/run-vm.sh --keep           # keeps the VM running: ssh + web UI at https://127.0.0.1:8443
```

In CI the same script runs directly on the GitHub runner (`.github/workflows/e2e.yml`).

## Project structure

```
cmd/wgmanage/main.go        Cobra CLI — serve, peer, token, qr, send, import, interface setup, tls, backup, apikey
internal/
  config/
    config.go               TOML configuration (Server, Auth, WG, SMTP, Threema, Log)
    publicip.go             Public IP auto-detection (parallel, net.ParseIP validation)
  model/
    types.go                Shared types with JSON+YAML tags (Peer, Token, Interface, Secret)
    routes_i18n.go          Route mode explanations in every UI language
  store/
    peers.go                YAML CRUD + sync.Mutex + flock + atomic write + SaveBatch
    secrets.go              AES-256-GCM encryption of private keys, atomic write
    tokens.go               One-time tokens, atomic Claim(), purge
  wg/
    iface.go                ManagerIface + degradedManager (no-op for offline mode)
    manager.go              wgctrl wrapper (AddPeer, RemovePeer, Stats, DevicePublicKey)
    keygen.go               wgtypes.GenerateKey() — keypair + preshared key
    confgen.go              Client .conf, peer file (wg setconf) and `interface setup` for the root wg0.conf
    ippool.go               ServerIP (address allocation: store.NextFreeIP)
    reconciler.go           Diff peers.yaml vs wgctrl kernel state → apply
    watcher.go              fsnotify + time.Timer debounce (500ms)
    monitor.go              Background goroutine: stats poll, expiry enforcement
    importer.go             Import from a running WG: kernel + client .conf files
  api/
    router.go               chi router, middleware stack, NewServer
    auth.go                 BearerAuth (constant-time), IPAllowlist, RateLimit (with GC)
    peers.go                Peer CRUD + RotateKeys (secrets-first order)
    tokens.go               Token generation, HMAC verification, claim pages
    interfaces.go           Interface CRUD + CIDR/endpoint validation
    send.go                 SendEmail + SendThreema (shared buildMsg helper)
    export.go               ZIP backup handler
    webui.go                Embedded web UI handler
  i18n/
    i18n.go, messages.go    Translations of server-side texts (claim pages, e-mail, Threema, .conf)
  notify/
    notifier.go             Notifier interface + Dispatcher
    qr.go                   PNG + ASCII terminal QR
    email.go                SMTP backend (go-mail)
    threema.go              Threema Gateway (E2E via send_e2e, or the simple API)
  tls/
    acme.go                 certmagic HTTPS setup + HTTP redirect/challenge
    listeners.go            Shared port of the admin and public listeners (dispatch by local address)
    selfsigned.go           Self-signed certificate (regenerated on IP change, key permissions)
  web/
    static/index.html       Embedded admin dashboard
    static/i18n.js          Web UI translations and the language switcher
selinux/
  wgmanage.cil              SELinux module for RHEL/Fedora (wg-quick reads data_dir)
```

## Dependencies

| Package | Purpose |
|---|---|
| `golang.zx2c4.com/wireguard/wgctrl` | Direct control of the WG kernel via netlink |
| `github.com/caddyserver/certmagic` | Let's Encrypt / ACME automatic certificate management |
| `github.com/go-chi/chi/v5` | HTTP router |
| `github.com/gofrs/flock` | Cross-process file locking (flock syscall) |
| `gopkg.in/yaml.v3` | YAML storage |
| `github.com/fsnotify/fsnotify` | Watching peers.yaml for changes |
| `github.com/skip2/go-qrcode` | QR code generation (PNG + ASCII) |
| `github.com/wneessen/go-mail` | SMTP e-mail with STARTTLS |
| `github.com/spf13/cobra` | CLI framework |
| `golang.org/x/crypto` | HKDF for deriving encryption keys |
| `github.com/google/uuid` | UUID generation for peer IDs |
| `github.com/BurntSushi/toml` | TOML config parsing |

## License

wgmanage is free for **non-commercial use** under the [wgmanage License](../LICENSE) (MIT with an added non-commercial condition). Every copy and every fork must keep the copyright notice, the license text and a link to the original project, and state that it is based on wgmanage. Commercial use requires the author's written permission.
