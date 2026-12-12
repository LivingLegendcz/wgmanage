#!/usr/bin/env bash
# Spustí end-to-end test wgmanage v jednorázovém QEMU virtuálu (Ubuntu 24.04
# cloud image, systemd, WireGuard v kernelu). Hostitel se nemění: vše běží ve VM,
# disk VM je overlay, který se po skončení smaže.
#
# Použití:
#   test/e2e/run-vm.sh            # sestaví, spustí test, vypne VM
#   test/e2e/run-vm.sh --keep     # VM nechá běžet (ssh + web UI na https://127.0.0.1:8443)
#   test/e2e/run-vm.sh --debs DIR # .deb balíky (make, wireguard-tools) pro VM bez internetu
#
# Potřebuje: qemu-system-x86_64, qemu-img, cloud-localds (balík cloud-image-utils),
# ssh, ssh-keygen, curl, Go. S /dev/kvm trvá běh ~2 minuty, bez KVM (čistá emulace)
# ~5 minut.
#   Debian/Ubuntu: sudo apt install qemu-system-x86 qemu-utils cloud-image-utils openssh-client
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
CACHE=${WGM_E2E_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/wgmanage-e2e}
IMAGE_URL=${WGM_E2E_IMAGE:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}
SSH_PORT=${WGM_E2E_SSH_PORT:-2222}
WEB_PORT=${WGM_E2E_WEB_PORT:-8443}
KEEP=0
DEBS=""

while [ $# -gt 0 ]; do
	case $1 in
	--keep) KEEP=1 ;;
	--debs) DEBS=$(cd "$2" && pwd); shift ;;
	-h | --help) sed -n '2,15p' "$0"; exit 0 ;;
	*) echo "neznámý argument: $1" >&2; exit 2 ;;
	esac
	shift
done

for c in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen curl go; do
	command -v "$c" >/dev/null || { echo "✗ chybí $c (viz hlavička skriptu)" >&2; exit 2; }
done

mkdir -p "$CACHE"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/wgm-e2e.XXXXXX")
QEMU_PID=""
cleanup() {
	if [ "$KEEP" = 0 ]; then
		[ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null && wait "$QEMU_PID" 2>/dev/null
		rm -rf "$WORK"
	fi
}
trap cleanup EXIT

echo "── Build (statická binárka pro VM)"
(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 make build >/dev/null)

echo "── Image"
IMG=$CACHE/$(basename "$IMAGE_URL")
if [ ! -f "$IMG" ]; then
	curl -fL --progress-bar -o "$IMG.part" "$IMAGE_URL" && mv "$IMG.part" "$IMG"
fi
qemu-img create -q -f qcow2 -F qcow2 -b "$IMG" "$WORK/disk.qcow2" 10G

ssh-keygen -q -t ed25519 -N '' -f "$WORK/id"
cat >"$WORK/user-data" <<EOF
#cloud-config
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys: ["$(cat "$WORK/id.pub")"]
EOF
printf 'instance-id: wgm-e2e\nlocal-hostname: wgm-e2e\n' >"$WORK/meta-data"
cloud-localds "$WORK/seed.iso" "$WORK/user-data" "$WORK/meta-data"

ACCEL=(-accel tcg,thread=multi -cpu max)
if [ -w /dev/kvm ]; then ACCEL=(-accel kvm -cpu host); else echo "ℹ /dev/kvm není k dispozici — čistá emulace, bude to pomalejší"; fi

echo "── Start VM ($WORK)"
qemu-system-x86_64 -machine q35 "${ACCEL[@]}" -smp "$(nproc 2>/dev/null || echo 2)" -m 2048 \
	-display none -serial "file:$WORK/console.log" \
	-drive "file=$WORK/disk.qcow2,if=virtio" -drive "file=$WORK/seed.iso,if=virtio,format=raw" \
	-netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22,hostfwd=tcp:127.0.0.1:$WEB_PORT-:8443" \
	-device virtio-net-pci,netdev=n0 &
QEMU_PID=$!

SSH=(ssh -i "$WORK/id" -p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
	-o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=15 root@127.0.0.1)
for i in $(seq 1 90); do
	"${SSH[@]}" true 2>/dev/null && break
	kill -0 "$QEMU_PID" 2>/dev/null || { echo "✗ QEMU skončil, viz $WORK/console.log" >&2; KEEP=1; exit 1; }
	[ "$i" = 90 ] && { echo "✗ VM nenaběhla do 15 minut, viz $WORK/console.log" >&2; exit 1; }
	sleep 10
done
"${SSH[@]}" 'cloud-init status --wait >/dev/null 2>&1 || true'
echo "✓ VM běží"

echo "── Balíky ve VM"
if [ -n "$DEBS" ]; then
	tar -C "$DEBS" -cf - . | "${SSH[@]}" 'mkdir -p /tmp/debs && tar -C /tmp/debs -xf - && dpkg -i /tmp/debs/*.deb >/dev/null'
else
	"${SSH[@]}" 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq make wireguard-tools >/dev/null'
fi

echo "── Kopie repozitáře"
(cd "$REPO" && tar --exclude=.git -cf - .) | "${SSH[@]}" 'rm -rf /root/wgmanage && mkdir /root/wgmanage && tar -C /root/wgmanage -xf -'

echo "── E2E test"
set +e
"${SSH[@]}" /root/wgmanage/test/e2e/e2e.sh /root/wgmanage
RC=$?
set -e

if [ "$KEEP" = 1 ]; then
	cat <<EOF

VM běží dál (PID $QEMU_PID, adresář $WORK):
  ssh:    ${SSH[*]}
  web UI: https://127.0.0.1:$WEB_PORT  (po: systemctl start wgmanage; API klíč: grep api_key /etc/wgmanage/config.toml)
  vypnout: kill $QEMU_PID && rm -rf $WORK
EOF
fi
exit $RC
