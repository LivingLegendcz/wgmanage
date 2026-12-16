# wgmanage

[English](README.md) · [Čeština](README.cs.md) · [Polski](README.pl.md) · **Español** · [中文](README.zh.md)

Herramienta de gestión de WireGuard: un único binario, sin base de datos, sin Docker. Funciona como servicio systemd en un servidor Linux sin interfaz gráfica.

![Panel web de wgmanage](docs/screenshot.png)

> Esta es una versión resumida de la documentación. La descripción completa (arquitectura, API REST, seguridad, actualización, desarrollo) está en el [README en inglés](docs/guide.md).

## Qué hace

- Genera claves WireGuard para usuarios nuevos (asignación automática de IP)
- Gestiona peers: añadir / desactivar / eliminar / editar / renovar claves
- Entrega la configuración a los usuarios: **código QR en la terminal**, **enlace HTTPS de un solo uso**, **correo (SMTP)**, **Threema**
- Panel de administración web — acceso con clave API, sin registro
- HTTPS con certificado automático de Let's Encrypt (ACME) o detección de la IP pública
- Importa peers existentes de un WireGuard en funcionamiento
- Modos de enrutamiento del cliente (todo el tráfico, sin kill switch, internet por la VPN con la red local directa, split tunnel, lista de redes propia)
- Marca los peers inactivos y, opcionalmente, los desactiva
- Registro de auditoría con cadena de hashes HMAC
- Interfaz en cinco idiomas (inglés, checo, polaco, español, chino), inglés por defecto

Por defecto, las claves del cliente se generan en su navegador: el servidor solo recibe la clave pública y nunca conoce la privada.

## Instalación

**Binario precompilado** (Linux x86_64 o ARM64, desde [Releases](https://github.com/LivingLegendcz/wgmanage/releases/latest)), sin necesidad de Go:

```bash
sudo apt install wireguard wireguard-tools make     # RHEL/Fedora: sudo dnf install wireguard-tools make
curl -LO https://github.com/LivingLegendcz/wgmanage/releases/latest/download/wgmanage-linux-amd64.tar.gz   # ARM64: wgmanage-linux-arm64.tar.gz
tar xzf wgmanage-linux-amd64.tar.gz && cd wgmanage-*-linux-amd64
sudo make install-prebuilt
```

Después continúe con el paso 4 (configuración). **Desde el código fuente:**

```bash
# 1. Dependencias (Debian/Ubuntu)
sudo apt install wireguard wireguard-tools golang-go

# 2. Compilación
git clone https://github.com/LivingLegendcz/wgmanage && cd wgmanage
make build

# 3. Instalación
sudo make install

# 4. Configuración
sudo wgmanage apikey generate-secret   # → master_secret en config.toml
sudo wgmanage apikey generate          # → api_key en config.toml
sudo nano /etc/wgmanage/config.toml

# 5. Arranque
sudo systemctl enable --now wgmanage      # un WireGuard existente se importa en el primer arranque
sudo wgmanage interface setup             # wg0.conf carga los peers de /var/lib/wgmanage/wg0.peers
sudo systemctl enable --now wg-quick@wg0
```

RHEL, Fedora, Rocky, Alma (SELinux, firewalld): consulte la [documentación completa](docs/guide.md#rhel-fedora-rocky-alma-selinux-firewalld).

## Configuración (lo esencial)

```toml
# /etc/wgmanage/config.toml
[server]
domain        = "vpn.example.com"   # Let's Encrypt
listen_https  = "10.10.0.1:443"     # panel y API solo en la dirección de la VPN
listen_public = ":443"              # desde internet solo los enlaces de un solo uso /claim/*
data_dir      = "/var/lib/wgmanage"
master_secret = "hex64..."          # wgmanage apikey generate-secret (OBLIGATORIO)
language      = "es"                # en | cs | pl | es | zh — páginas de enlace, correo/Threema, comentarios en .conf

[auth]
api_key = "hex64..."                # wgmanage apikey generate (OBLIGATORIO)
allowed_admin_cidrs = ["10.10.0.0/24"]   # RECOMENDADO: panel solo desde la VPN
```

Todas las opciones con comentarios están en [config.example.toml](config.example.toml).

## Idiomas

- **Panel web:** el selector de idioma está en la barra superior y en la pantalla de acceso. El navegador recuerda la elección; sin ella el panel está en inglés.
- **Página del enlace de un solo uso:** el idioma lo fija `server.language` (por defecto `en`). El usuario puede cambiarlo en la página (`?lang=es`, etc.) sin gastar el enlace.
- **Correo, Threema y comentarios en el `.conf` generado:** en el idioma de `server.language`.
- **La CLI, los registros y los mensajes de error de la API** están en inglés.

## Uso

Panel: `https://10.10.0.1` (a través del túnel VPN), acceso con la clave API.

```bash
wgmanage peer list    [--interface wg0]
wgmanage peer add     --name "ana-portatil" --interface wg0 [--route-mode split --routes 192.168.1.0/24]
wgmanage token create --peer <uuid> --ttl 24          # enlace HTTPS de un solo uso
wgmanage qr           --peer <uuid> --interface wg0   # código QR en la terminal
wgmanage peer disable --peer <uuid> --interface wg0
wgmanage audit verify --from-journal                # verificar el registro de auditoría
wgmanage backup --out backup.zip
```

## Licencia

wgmanage es gratuito para **uso no comercial** bajo la [wgmanage License](LICENSE) (MIT con una condición no comercial añadida). Toda copia y todo fork debe conservar el aviso de copyright, el texto de la licencia y un enlace al proyecto original, e indicar que se basa en wgmanage. El uso comercial requiere el permiso por escrito del autor. El texto vinculante de la licencia es el inglés.
