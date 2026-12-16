# wgmanage

[English](README.md) · **Čeština** · [Polski](README.pl.md) · [Español](README.es.md) · [中文](README.zh.md)

Nástroj pro správu WireGuard: jedna binárka, bez databáze, bez Dockeru. Běží jako systemd služba na Linux serveru bez grafiky a dává ti webový panel, CLI a REST API pro uživatele VPN.

![Webový panel wgmanage](docs/screenshot.png)

## Co umí

- Přidat, vypnout, upravit a smazat peery, rotovat klíče, automaticky přidělit IP
- Předat konfiguraci jako **QR kód**, **jednorázový HTTPS odkaz**, **e-mail** nebo **Threema**
- Klíče klienta se mohou generovat v jeho prohlížeči, server pak privátní klíč nikdy nezná
- Webový panel (přihlášení API klíčem), CLI a REST API
- HTTPS s automatickým certifikátem Let's Encrypt
- Při prvním startu převezme existující WireGuard
- Režimy směrování klienta: vše přes VPN, split tunnel, internet přes VPN a místní síť napřímo, vlastní
- Detekce nečinných peerů, přístup s expirací, auditní log odolný proti úpravám
- Rozhraní v angličtině, češtině, polštině, španělštině a čínštině

## Instalace

**Hotová binárka** (Linux x86_64 nebo ARM64, z [Releases](https://github.com/LivingLegendcz/wgmanage/releases/latest)):

```bash
sudo apt install wireguard wireguard-tools make     # RHEL/Fedora: sudo dnf install wireguard-tools make
curl -LO https://github.com/LivingLegendcz/wgmanage/releases/latest/download/wgmanage-linux-amd64.tar.gz   # ARM64: wgmanage-linux-arm64.tar.gz
tar xzf wgmanage-linux-amd64.tar.gz && cd wgmanage-*-linux-amd64
sudo make install-prebuilt
```

**Ze zdrojáků** (potřebuje Go): `git clone https://github.com/LivingLegendcz/wgmanage && cd wgmanage && sudo make install`

Pak nastavení a spuštění:

```bash
sudo wgmanage apikey generate-secret   # → master_secret do /etc/wgmanage/config.toml
sudo wgmanage apikey generate          # → api_key do /etc/wgmanage/config.toml
sudo nano /etc/wgmanage/config.toml    # doména, adresy pro naslouchání (viz config.example.toml)
sudo systemctl enable --now wgmanage
sudo wgmanage interface setup && sudo systemctl enable --now wg-quick@wg0
```

Panel otevřeš na `https://<VPN adresa serveru>` a přihlásíš se API klíčem.

## Použití

```bash
wgmanage peer add     --name "anna-laptop" --interface wg0
wgmanage token create --peer <uuid> --ttl 24          # jednorázový HTTPS odkaz
wgmanage qr           --peer <uuid> --interface wg0   # QR kód v terminálu
wgmanage peer list
```

## Dokumentace

[Kompletní dokumentace](docs/guide.cs.md) popisuje konfiguraci, RHEL/SELinux, REST API, bezpečnost, režimy směrování, upgrade a vývoj.

## Licence

wgmanage je zdarma pro **nekomerční použití** pod licencí [wgmanage License](LICENSE) (MIT s doplněnou nekomerční podmínkou). Každá kopie a každý fork musí zachovat copyright, text licence a odkaz na původní projekt a uvést, že vychází z wgmanage. Komerční použití je možné jen s písemným svolením autora.
