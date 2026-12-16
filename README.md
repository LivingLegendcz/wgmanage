# wgmanage

**English** · [Čeština](README.cs.md) · [Polski](README.pl.md) · [Español](README.es.md) · [中文](README.zh.md)

WireGuard management tool: a single binary, no database, no Docker. Runs as a systemd service on a headless Linux server and gives you a web dashboard, a CLI and a REST API for your VPN users.

![wgmanage web dashboard](docs/screenshot.png)

## Features

- Add, disable, edit and delete peers, rotate keys, automatic IP assignment
- Hand out configs as a **QR code**, a **one-time HTTPS link**, **e-mail** or **Threema**
- Client keys can be generated in the user's browser, so the server never sees the private key
- Web dashboard (sign in with an API key), CLI and REST API
- HTTPS with automatic Let's Encrypt certificates
- Imports an existing WireGuard setup on first start
- Client routing modes: full tunnel, split tunnel, internet via VPN with local LAN direct, custom
- Idle peer detection, expiring access, tamper-evident audit log
- UI in English, Czech, Polish, Spanish and Chinese

## Installation

**Prebuilt binary** (Linux x86_64 or ARM64, from [Releases](https://github.com/LivingLegendcz/wgmanage/releases/latest)):

```bash
sudo apt install wireguard wireguard-tools make     # RHEL/Fedora: sudo dnf install wireguard-tools make
curl -LO https://github.com/LivingLegendcz/wgmanage/releases/latest/download/wgmanage-linux-amd64.tar.gz   # ARM64: wgmanage-linux-arm64.tar.gz
tar xzf wgmanage-linux-amd64.tar.gz && cd wgmanage-*-linux-amd64
sudo make install-prebuilt
```

**From source** (needs Go): `git clone https://github.com/LivingLegendcz/wgmanage && cd wgmanage && sudo make install`

Then configure and start:

```bash
sudo wgmanage apikey generate-secret   # → master_secret in /etc/wgmanage/config.toml
sudo wgmanage apikey generate          # → api_key in /etc/wgmanage/config.toml
sudo nano /etc/wgmanage/config.toml    # domain, listen addresses (see config.example.toml)
sudo systemctl enable --now wgmanage
sudo wgmanage interface setup && sudo systemctl enable --now wg-quick@wg0
```

Open the dashboard at `https://<server VPN address>` and sign in with the API key.

## Usage

```bash
wgmanage peer add     --name "anna-laptop" --interface wg0
wgmanage token create --peer <uuid> --ttl 24          # one-time HTTPS link
wgmanage qr           --peer <uuid> --interface wg0   # QR code in the terminal
wgmanage peer list
```

## Documentation

The [full documentation](docs/guide.md) covers configuration, RHEL/SELinux, the REST API, security, routing modes, upgrading and development.

## License

wgmanage is free for **non-commercial use** under the [wgmanage License](LICENSE) (MIT with an added non-commercial condition). Every copy and every fork must keep the copyright notice, the license text and a link to the original project, and state that it is based on wgmanage. Commercial use requires the author's written permission.
