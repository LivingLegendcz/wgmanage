# wgmanage

[English](README.md) · [Čeština](README.cs.md) · **Polski** · [Español](README.es.md) · [中文](README.zh.md)

Narzędzie do zarządzania WireGuard: jeden plik binarny, bez bazy danych, bez Dockera. Działa jako usługa systemd na serwerze Linux bez interfejsu graficznego.

![Panel WWW wgmanage](docs/screenshot.png)

> To jest skrócona wersja dokumentacji. Pełny opis (architektura, REST API, bezpieczeństwo, aktualizacja, rozwój) znajdziesz w [README po angielsku](docs/guide.md).

## Co robi

- Generuje klucze WireGuard dla nowych użytkowników (automatyczne przydzielanie IP)
- Zarządza peerami: dodawanie / wyłączanie / usuwanie / edycja / wymiana kluczy
- Przekazuje konfigurację użytkownikom: **kod QR w terminalu**, **jednorazowy link HTTPS**, **e-mail (SMTP)**, **Threema**
- Panel administracyjny w przeglądarce — logowanie kluczem API, bez rejestracji
- HTTPS z automatycznym certyfikatem Let's Encrypt (ACME) albo wykrywanie publicznego IP
- Import istniejących peerów z działającego WireGuard
- Tryby routingu klienta (cały ruch, bez kill switcha, internet przez VPN z lokalną siecią bezpośrednio, split tunnel, własna lista sieci)
- Oznacza nieaktywne peery i opcjonalnie sam je wyłącza
- Dziennik audytu z łańcuchem hashy HMAC
- Interfejs w pięciu językach (angielski, czeski, polski, hiszpański, chiński), domyślnie angielski

Klucze klienta powstają domyślnie w jego przeglądarce: serwer otrzymuje tylko klucz publiczny i nigdy nie zna klucza prywatnego.

## Instalacja

**Gotowa binarka** (Linux x86_64 lub ARM64, z [Releases](https://github.com/LivingLegendcz/wgmanage/releases/latest)), bez potrzeby Go:

```bash
sudo apt install wireguard wireguard-tools make     # RHEL/Fedora: sudo dnf install wireguard-tools make
curl -LO https://github.com/LivingLegendcz/wgmanage/releases/latest/download/wgmanage-linux-amd64.tar.gz   # ARM64: wgmanage-linux-arm64.tar.gz
tar xzf wgmanage-linux-amd64.tar.gz && cd wgmanage-*-linux-amd64
sudo make install-prebuilt
```

Następnie przejdź do kroku 4 (konfiguracja). **Ze źródeł:**

```bash
# 1. Zależności (Debian/Ubuntu)
sudo apt install wireguard wireguard-tools golang-go

# 2. Kompilacja
git clone https://github.com/LivingLegendcz/wgmanage && cd wgmanage
make build

# 3. Instalacja
sudo make install

# 4. Konfiguracja
sudo wgmanage apikey generate-secret   # → master_secret do config.toml
sudo wgmanage apikey generate          # → api_key do config.toml
sudo nano /etc/wgmanage/config.toml

# 5. Uruchomienie
sudo systemctl enable --now wgmanage      # istniejący WireGuard zostanie zaimportowany przy pierwszym starcie
sudo wgmanage interface setup             # wg0.conf wczytuje peery z /var/lib/wgmanage/wg0.peers
sudo systemctl enable --now wg-quick@wg0
```

RHEL, Fedora, Rocky, Alma (SELinux, firewalld): zobacz [pełną dokumentację](docs/guide.md#rhel-fedora-rocky-alma-selinux-firewalld).

## Konfiguracja (najważniejsze)

```toml
# /etc/wgmanage/config.toml
[server]
domain        = "vpn.example.com"   # Let's Encrypt
listen_https  = "10.10.0.1:443"     # panel i API tylko na adresie VPN
listen_public = ":443"              # z internetu tylko jednorazowe linki /claim/*
data_dir      = "/var/lib/wgmanage"
master_secret = "hex64..."          # wgmanage apikey generate-secret (WYMAGANE)
language      = "pl"                # en | cs | pl | es | zh — strony linków, e-mail/Threema, komentarze w .conf

[auth]
api_key = "hex64..."                # wgmanage apikey generate (WYMAGANE)
allowed_admin_cidrs = ["10.10.0.0/24"]   # ZALECANE: panel tylko z VPN
```

Wszystkie opcje z komentarzami są w [config.example.toml](config.example.toml).

## Języki

- **Panel w przeglądarce:** przełącznik języka jest na górnym pasku i na ekranie logowania. Wybór zapamiętuje przeglądarka; bez wyboru panel jest po angielsku.
- **Strona jednorazowego linku:** język ustawia `server.language` (domyślnie `en`). Użytkownik może go przełączyć na stronie (`?lang=pl` itd.), link nie zostaje przy tym zużyty.
- **E-mail, Threema i komentarze w wygenerowanym `.conf`:** w języku `server.language`.
- **CLI, logi i komunikaty błędów API** są po angielsku.

## Użycie

Panel: `https://10.10.0.1` (przez tunel VPN), logowanie kluczem API.

```bash
wgmanage peer list    [--interface wg0]
wgmanage peer add     --name "jan-laptop" --interface wg0 [--route-mode split --routes 192.168.1.0/24]
wgmanage token create --peer <uuid> --ttl 24          # jednorazowy link HTTPS
wgmanage qr           --peer <uuid> --interface wg0   # kod QR w terminalu
wgmanage peer disable --peer <uuid> --interface wg0
wgmanage audit verify --from-journal                # weryfikacja dziennika audytu
wgmanage backup --out backup.zip
```

## Licencja

wgmanage jest darmowy do **użytku niekomercyjnego** na licencji [wgmanage License](LICENSE) (MIT z dodanym warunkiem niekomercyjnym). Każda kopia i każdy fork musi zachować informację o prawach autorskich, treść licencji i link do oryginalnego projektu oraz podać, że bazuje na wgmanage. Użycie komercyjne wymaga pisemnej zgody autora. Wiążący jest angielski tekst licencji.
