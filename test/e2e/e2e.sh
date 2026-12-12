#!/usr/bin/env bash
# End-to-end test wgmanage na skutečném systému se systemd a WireGuard v kernelu.
#
# Spouští se jako root na čistém Ubuntu/Debianu (VM z test/e2e/run-vm.sh nebo
# GitHub Actions runner). Systém MĚNÍ: instaluje wgmanage přes `make install`,
# vytváří wg0, síťové namespace a veth páry. Nespouštěj na produkčním serveru.
#
# Použití:  sudo test/e2e/e2e.sh [cesta k repozitáři]
#   Binárka se bere z build/wgmanage, pokud existuje (make -o build install),
#   jinak se sestaví přes `make install` (vyžaduje Go).
set -euo pipefail

REPO=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
API=https://127.0.0.1:8443
SERVER_PUB=192.0.2.1        # veth adresa serveru = "veřejná" adresa pro klienty
SUBNET=10.10.0.0/24
SERVER_WG=10.10.0.1

PASS=0
FAIL=0
FAILED=()
ok()   { PASS=$((PASS+1)); echo "  ✓ $*"; }
bad()  { FAIL=$((FAIL+1)); FAILED+=("$*"); echo "  ✗ $*"; }
step() { echo; echo "── $*"; }
check() { local d=$1; shift; if "$@" >/tmp/e2e-check.log 2>&1; then ok "$d"; else bad "$d"; sed 's/^/      /' /tmp/e2e-check.log | tail -n 15; fi; }
die()  { echo "✗ $*" >&2; summary; exit 1; }
summary() {
	echo
	echo "════════ výsledek: $PASS OK, $FAIL chyb ════════"
	for f in "${FAILED[@]}"; do echo "  ✗ $f"; done
}

[ "$(id -u)" = 0 ] || { echo "spusť jako root" >&2; exit 2; }

json() { python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d=d[int(k)] if isinstance(d,list) else d[k]
print(d)' "$1"; }

api() { # api METHOD PATH [JSON] — vypíše tělo, selže při HTTP >= 400
	local m=$1 p=$2 body=${3:-}
	local args=(-sS -k --fail-with-body -X "$m" -H "Authorization: Bearer $API_KEY")
	[ -n "$body" ] && args+=(-H 'Content-Type: application/json' --data "$body")
	curl "${args[@]}" "$API$p"
}

journal() { journalctl -u wgmanage --no-pager -o cat --since "@$T0" 2>/dev/null; }

in_ns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

cleanup_net() {
	for ns in cl1 cl2 cl3; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del "$ns" 2>/dev/null || true
	done
	ip link del veth-srv 2>/dev/null || true
}

# Klient = síťový namespace s veth do "internetu" (bridge e2ebr) a vlastním wg rozhraním.
make_client() { # make_client NS IP
	local ns=$1 ip=$2
	ip netns add "$ns"
	ip link add "v-$ns" type veth peer name eth0 netns "$ns"
	ip link set "v-$ns" master e2ebr up
	in_ns "$ns" ip addr add "$ip/24" dev eth0
	in_ns "$ns" ip link set eth0 up
	in_ns "$ns" ip link set lo up
}

# Nahodí klientský tunel z .conf (wg-quick by sahal na resolvconf hlavního systému,
# proto se rozhraní skládá ručně přes `wg setconf`).
client_up() { # client_up NS CONF
	local ns=$1 conf=$2 addr
	chmod 600 "$conf"
	addr=$(sed -n 's/^Address *= *//p' "$conf" | cut -d, -f1)
	in_ns "$ns" ip link add wg0 type wireguard
	in_ns "$ns" wg setconf wg0 <(wg-quick strip "$conf")
	in_ns "$ns" ip addr add "$addr" dev wg0
	in_ns "$ns" ip link set wg0 up
	in_ns "$ns" ip route add "$SUBNET" dev wg0 2>/dev/null || true
}

# Uložený privátní klíč je šifrovaný; prázdný (klient si ho drží sám) je private_key: "".
no_private_key() { ! grep -A3 "$1:" /var/lib/wgmanage/peers-secrets.yaml | grep -E 'private_key: *[^" ]'; }

ping_srv() { in_ns "$1" ping -c 3 -W 2 -i 0.3 "$SERVER_WG"; }
no_ping()  { ! in_ns "$1" ping -c 2 -W 1 -i 0.3 "$SERVER_WG"; }

wait_for() { # wait_for SECONDS CMD...
	local t=$1; shift
	for _ in $(seq 1 $((t*2))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done
	"$@"
}

# ─────────────────────────────────────────────────────────────────────────────
step "Příprava systému"
command -v wg >/dev/null || die "chybí wireguard-tools"
modprobe wireguard 2>/dev/null || true
ip link add e2e-probe type wireguard 2>/dev/null && ip link del e2e-probe || die "kernel neumí WireGuard"
command -v systemctl >/dev/null && [ -d /run/systemd/system ] || die "chybí systemd"
cleanup_net
systemctl stop wgmanage wg-quick@wg0 2>/dev/null || true
rm -rf /etc/wgmanage /var/lib/wgmanage /etc/wireguard/wg0.conf* /etc/wireguard/wg1.conf*
ip link del e2ebr 2>/dev/null || true
ip link add e2ebr type bridge && ip addr add "$SERVER_PUB/24" dev e2ebr && ip link set e2ebr up
ok "bridge e2ebr ($SERVER_PUB) připraven"
T0=$(date +%s)

step "make install"
cd "$REPO"
if [ -x build/wgmanage ]; then make -o build install >/tmp/e2e-install.log 2>&1; else make install >/tmp/e2e-install.log 2>&1; fi \
	&& ok "make install" || { cat /tmp/e2e-install.log; die "make install selhal"; }
check "binárka /usr/local/bin/wgmanage" test -x /usr/local/bin/wgmanage
check "uživatel wgmanage" id wgmanage
check "/etc/wireguard je 700 root" bash -c '[ "$(stat -c %a:%U /etc/wireguard)" = 700:root ]'
check "/var/lib/wgmanage patří službě" bash -c '[ "$(stat -c %U /var/lib/wgmanage)" = wgmanage ]'

step "Konfigurace"
SECRET=$(wgmanage apikey generate-secret | grep -oE '[0-9a-f]{64}' | head -1)
API_KEY=$(wgmanage apikey generate | grep -oE '[0-9a-f]{64}' | head -1)
[ -n "$SECRET" ] && [ -n "$API_KEY" ] || die "nepodařilo se vygenerovat klíče"
cat >/etc/wgmanage/config.toml <<EOF
[server]
public_ip     = "$SERVER_PUB"
listen_https  = ":8443"
data_dir      = "/var/lib/wgmanage"
master_secret = "$SECRET"

[auth]
api_key = "$API_KEY"

[wireguard]
config_dir       = "/etc/wireguard"
monitor_interval = "5s"

[log]
level  = "debug"
format = "text"
EOF
ok "config.toml zapsán"

step "Start služby (bez interfacu)"
systemctl enable --now wgmanage >/dev/null 2>&1
check "služba běží" wait_for 15 systemctl is-active wgmanage
check "/healthz odpovídá" wait_for 15 curl -sSfk "$API/healthz"
check "admin API bez klíče vrací 401" bash -c "[ \"\$(curl -sk -o /dev/null -w '%{http_code}' $API/api/v1/interfaces)\" = 401 ]"
check "služba běží jako wgmanage (ne root)" bash -c '[ "$(ps -o user= -p $(systemctl show -p MainPID --value wgmanage))" = wgmanage ]'

step "Vytvoření wg0 přes API + interface setup"
check "POST /interfaces wg0" api POST /api/v1/interfaces "{\"name\":\"wg0\",\"subnet\":\"$SUBNET\",\"listen_port\":51820,\"endpoint\":\"$SERVER_PUB:51820\"}"
check "wgmanage interface setup -i wg0" wgmanage interface setup -i wg0
check "wg0.conf patří rootovi, 600" bash -c '[ "$(stat -c %a:%U /etc/wireguard/wg0.conf)" = 600:root ]'
check "wg0.conf načítá peery přes wg addconf" grep -q 'wg addconf' /etc/wireguard/wg0.conf
check "systemctl enable --now wg-quick@wg0" systemctl enable --now wg-quick@wg0
check "wg0 je nahoře" wg show wg0
check "port 51820" bash -c '[ "$(wg show wg0 listen-port)" = 51820 ]'

step "Peer přes API → claim odkaz → klient 1"
P1=$(api POST /api/v1/interfaces/wg0/peers '{"name":"e2e-api","notes":"e2e"}') || die "přidání peera přes API selhalo: $P1"
P1_ID=$(echo "$P1" | json id); P1_PUB=$(echo "$P1" | json public_key)
ok "peer e2e-api ($P1_ID)"
check "peer je v kernelu" wait_for 5 bash -c "wg show wg0 peers | grep -qF '$P1_PUB'"
check "peer je ve wg0.peers" wait_for 5 grep -qF "$P1_PUB" /var/lib/wgmanage/wg0.peers
TOK=$(api POST "/api/v1/interfaces/wg0/peers/$P1_ID/tokens" '{"ttl_hours":1}') || die "token: $TOK"
URL=$(echo "$TOK" | json claim_url)
ok "claim odkaz $URL"
URL=${URL/https:\/\/$SERVER_PUB:8443/$API}
check "GET /claim stránka (bez tajných dat)" bash -c "curl -sSfk '$URL' | grep -qv PrivateKey"
check "GET /claim nespálí token" bash -c "curl -sSfk '$URL' >/dev/null"
curl -sSfk "$URL/download" -o /tmp/e2e-cl1.conf && ok "stažení .conf přes claim" || bad "stažení .conf přes claim"
check ".conf obsahuje PrivateKey a endpoint" bash -c "grep -q PrivateKey /tmp/e2e-cl1.conf && grep -q 'Endpoint = $SERVER_PUB:51820' /tmp/e2e-cl1.conf"
check "druhé stažení je odmítnuté (jednorázový token)" bash -c "! curl -sSfk '$URL/download' -o /dev/null"
make_client cl1 192.0.2.11
client_up cl1 /tmp/e2e-cl1.conf
check "klient 1: ping $SERVER_WG přes tunel" ping_srv cl1
check "handshake v kernelu" bash -c "wg show wg0 latest-handshakes | grep -F '$P1_PUB' | awk '{exit !(\$2>0)}'"

step "Peer přes CLI → token z CLI → klient 2"
OUT=$(wgmanage peer add --name e2e-cli --interface wg0 2>&1) || die "peer add: $OUT"
P2_ID=$(echo "$OUT" | sed -n 's/^ *ID: *//p'); P2_PUB=$(echo "$OUT" | sed -n 's/^ *Public key: *//p')
ok "peer e2e-cli ($P2_ID)"
check "CLI nechal soubory službě" bash -c '! find /var/lib/wgmanage ! -user wgmanage | grep -q .'
check "služba přenesla CLI peera do kernelu" wait_for 5 bash -c "wg show wg0 peers | grep -qF '$P2_PUB'"
OUT=$(wgmanage token create --peer "$P2_ID" --ttl 1 2>&1) || bad "token create: $OUT"
URL2=$(echo "$OUT" | grep -oE 'https://[^ ]+/claim/[^ ]+' | head -1)
URL2=${URL2/https:\/\/$SERVER_PUB:8443/$API}
# claim přes POST (jako prohlížeč) — vrací HTML s konfigurací
check "POST /claim vrátí konfiguraci" bash -c "curl -sSfk -X POST '$URL2' | grep -q 'data:text/plain'"
api GET "/api/v1/interfaces/wg0/peers/$P2_ID/config" >/tmp/e2e-cl2.conf && ok "admin stažení .conf" || bad "admin stažení .conf"
make_client cl2 192.0.2.12
client_up cl2 /tmp/e2e-cl2.conf
check "klient 2: ping $SERVER_WG přes tunel" ping_srv cl2

step "Claim s klíčem vygenerovaným u klienta (v0.3) → klient 3"
OUT=$(wgmanage peer add --name e2e-browser --interface wg0 2>&1) || bad "peer add: $OUT"
P3_ID=$(echo "$OUT" | sed -n 's/^ *ID: *//p'); P3_SRVPUB=$(echo "$OUT" | sed -n 's/^ *Public key: *//p')
TOK3=$(api POST "/api/v1/interfaces/wg0/peers/$P3_ID/tokens" '{"ttl_hours":1}' | json claim_url)
TOK3=${TOK3/https:\/\/$SERVER_PUB:8443/$API}
C3_PRIV=$(wg genkey); C3_PUB=$(echo "$C3_PRIV" | wg pubkey)
if R=$(curl -sSfk -X POST -H 'Content-Type: application/json' --data "{\"public_key\":\"$C3_PUB\"}" "$TOK3/pubkey" 2>&1); then
	ok "POST /claim/…/pubkey"
	echo "$R" | json config | sed "s|__CLIENT_PRIVATE_KEY__|$C3_PRIV|" >/tmp/e2e-cl3.conf
	check "server nedostal privátní klíč (placeholder v odpovědi)" bash -c "echo '$R' | grep -q __CLIENT_PRIVATE_KEY__"
	check "kernel má klientův veřejný klíč místo serverového" wait_for 5 bash -c "wg show wg0 peers | grep -qF '$C3_PUB' && ! wg show wg0 peers | grep -qF '$P3_SRVPUB'"
	check "peers-secrets.yaml nemá privátní klíč klienta 3" no_private_key "$P3_ID"
	check "admin .conf klienta 3 už nejde stáhnout s klíčem" bash -c "! curl -sk -H 'Authorization: Bearer $API_KEY' $API/api/v1/interfaces/wg0/peers/$P3_ID/config | grep -q '$C3_PRIV'"
	check "token je spotřebovaný" bash -c "! curl -sSfk -X POST -H 'Content-Type: application/json' --data '{\"public_key\":\"$C3_PUB\"}' '$TOK3/pubkey'"
	make_client cl3 192.0.2.13
	client_up cl3 /tmp/e2e-cl3.conf
	check "klient 3: ping $SERVER_WG přes tunel" ping_srv cl3
	check "smazání klienta 3 (CLI)" wgmanage peer delete --peer "$P3_ID" --interface wg0
	check "klient 3 odpojený" wait_for 5 no_ping cl3
else
	echo "  – endpoint /claim/…/pubkey v této verzi není ($R)"
fi

step "Zakázání / povolení peera"
check "disable přes API" api POST "/api/v1/interfaces/wg0/peers/$P1_ID/disable"
check "peer zmizel z kernelu" wait_for 5 bash -c "! wg show wg0 peers | grep -qF '$P1_PUB'"
check "klient 1 se nedostane přes tunel" no_ping cl1
check "enable přes CLI" wgmanage peer enable --peer "$P1_ID" --interface wg0
check "klient 1 znovu pingá" wait_for 10 ping_srv cl1

step "Restart služby"
check "systemctl restart wgmanage" systemctl restart wgmanage
check "služba po restartu běží" wait_for 15 curl -sSfk "$API/healthz"
check "peery v kernelu zůstaly" bash -c "[ \$(wg show wg0 peers | wc -l) = 2 ]"
check "API vrací oba peery" bash -c "[ \"\$(curl -sk -H 'Authorization: Bearer $API_KEY' $API/api/v1/interfaces/wg0/peers | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')\" = 2 ]"
check "klient 1 pingá po restartu služby" ping_srv cl1

step "Restart wg-quick@wg0 (peery z wg0.peers)"
check "systemctl restart wg-quick@wg0" systemctl restart wg-quick@wg0
check "peery načtené z wg0.peers" bash -c "[ \$(wg show wg0 peers | wc -l) = 2 ]"
# Klient po restartu serverového rozhraní obnoví handshake až po ~15 s bez odpovědi
# (WireGuard KEEPALIVE + REKEY timeout), proto delší čekání.
check "klient 1 pingá po restartu wg-quick" wait_for 40 ping_srv cl1
check "klient 2 pingá po restartu wg-quick" wait_for 40 ping_srv cl2

step "Reconcile po ruční editaci peers.yaml (smazání v kernelu)"
wg set wg0 peer "$P2_PUB" remove
check "restart služby vrátí peera do kernelu" bash -c "systemctl restart wgmanage && sleep 2 && wg show wg0 peers | grep -qF '$P2_PUB'"

step "Rotace klíčů a smazání"
check "rotate-keys přes API" api POST "/api/v1/interfaces/wg0/peers/$P2_ID/rotate-keys"
check "starý klíč klienta 2 už nefunguje" wait_for 5 bash -c "! wg show wg0 peers | grep -qF '$P2_PUB'"
check "smazání peera přes API" api DELETE "/api/v1/interfaces/wg0/peers/$P2_ID"
check "smazaný peer není v kernelu ani ve wg0.peers" bash -c "[ \$(wg show wg0 peers | wc -l) = 1 ] && [ \$(grep -c '^\[Peer\]' /var/lib/wgmanage/wg0.peers) = 1 ]"

step "Hardening a oprávnění"
check "služba nezapsala do /etc/wireguard" bash -c '[ "$(find /etc/wireguard -newer /etc/wireguard/wg0.conf -type f | wc -l)" = 0 ]'
check "peers-secrets.yaml je 600" bash -c '[ "$(stat -c %a /var/lib/wgmanage/peers-secrets.yaml)" = 600 ]'
check "privátní klíče nejsou v peers.yaml" bash -c '! grep -qi private /var/lib/wgmanage/peers.yaml'
check "token není v tokens.yaml v čitelné podobě" bash -c "! grep -qF '$(basename "$URL")' /var/lib/wgmanage/tokens.yaml"
check "token není v logu" bash -c "! journalctl -u wgmanage --no-pager --since @$T0 | grep -qF '$(basename "$URL")'"
check "API klíč není v logu" bash -c "! journalctl -u wgmanage --no-pager --since @$T0 | grep -qF '$API_KEY'"
check "neúspěšné přihlášení je v logu s IP" bash -c "curl -sk -H 'Authorization: Bearer spatny' $API/api/v1/interfaces >/dev/null; sleep 1; journalctl -u wgmanage --no-pager --since @$T0 | grep -i 'auth' | grep -q 127.0.0.1"

step "Nový interface přes API, když už /etc/wireguard/wg1.conf existuje"
printf '[Interface]\nPrivateKey = %s\nListenPort = 51821\nAddress = 10.20.0.1/24\n' "$(wg genkey)" >/etc/wireguard/wg1.conf
chmod 600 /etc/wireguard/wg1.conf
cp /etc/wireguard/wg1.conf /tmp/e2e-wg1.orig
api POST /api/v1/interfaces '{"name":"wg1","subnet":"10.20.0.0/24","listen_port":51821,"endpoint":"192.0.2.1:51821"}' >/dev/null 2>&1 || true
check "interface setup odmítne cizí klíč serveru" bash -c '! wgmanage interface setup -i wg1'
check "wg1.conf zůstal beze změny" cmp -s /etc/wireguard/wg1.conf /tmp/e2e-wg1.orig
rm -f /etc/wireguard/wg1.conf /tmp/e2e-wg1.orig

step "Audit log"
if wgmanage audit --help >/dev/null 2>&1; then
	AUD=/var/lib/wgmanage/audit.jsonl
	check "audit.jsonl existuje a patří službě" bash -c "[ \"\$(stat -c %U $AUD)\" = wgmanage ]"
	check "audit.jsonl není čitelný pro ostatní" bash -c "[ \$(( 0\$(stat -c %a $AUD) & 7 )) = 0 ]"
	check "wgmanage audit verify" wgmanage audit verify
	for a in interface.create peer.create token.create claim.download claim.server_keys peer.disable peer.enable peer.rotate_keys peer.delete auth.failed; do
		check "audit obsahuje $a" grep -q "\"action\":\"$a\"" "$AUD"
	done
	check "audit: CLI peer add je zapsaný" bash -c "grep '\"peer.create\"' $AUD | grep -q '$P2_ID'"
	check "audit neobsahuje tokeny ani API klíč" bash -c "! grep -qF -e '$(basename "$URL")' -e '$API_KEY' $AUD"
	cp "$AUD" /tmp/e2e-audit.jsonl
	python3 - /tmp/e2e-audit.jsonl <<'PY'
import json,sys
p=sys.argv[1]; lines=open(p).read().splitlines()
e=json.loads(lines[1]); e["peer_name"]="podvrh"; lines[1]=json.dumps(e)
open(p,"w").write("\n".join(lines)+"\n")
PY
	check "audit verify odhalí upravený záznam" bash -c "! wgmanage audit verify --file /tmp/e2e-audit.jsonl"
else
	echo "  – v této verzi audit log není (přidává ho v0.3)"
fi

step "SIGTERM / graceful shutdown"
T1=$(date +%s)
check "systemctl stop wgmanage" systemctl stop wgmanage
check "služba skončila čistě (Result=success)" bash -c '[ "$(systemctl show -p Result --value wgmanage)" = success ]'
check "log obsahuje ukončení" bash -c "journalctl -u wgmanage --no-pager -o cat --since @$T1 | grep -qiE 'shut|stop|ukonč'"
check "tunel běží i bez služby" ping_srv cl1
check "start po stopu" bash -c "systemctl start wgmanage && sleep 1 && systemctl is-active wgmanage"
check "kill -TERM MainPID" bash -c 'kill -TERM $(systemctl show -p MainPID --value wgmanage); sleep 3; [ "$(systemctl show -p Result --value wgmanage)" = success ]'

summary
echo
echo "Log služby: journalctl -u wgmanage --since @$T0"
cleanup_net
[ "$FAIL" = 0 ]
