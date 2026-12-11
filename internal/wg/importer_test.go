package wg

import (
	"os"
	"path/filepath"
	"testing"
)

// Findings 8, 9, 14: the importer keeps the server address, search domains
// and the endpoint/keepalive of site-to-site peers.
func TestParseWGConf(t *testing.T) {
	p := filepath.Join(t.TempDir(), "wg0.conf")
	os.WriteFile(p, []byte(`[Interface]
Address = 10.10.0.254/24, fd00::1/64
DNS = 10.0.0.1, corp.lan
ListenPort = 51820

# branch
[Peer]
PublicKey = SITE=
Endpoint = branch.example.com:51820
PersistentKeepalive = 15
AllowedIPs = 10.20.0.0/24

[Peer]
PublicKey = ROAD=
AllowedIPs = 10.10.0.2/32
`), 0600)
	sc := parseWGConf(p)
	if sc.Subnet != "10.10.0.0/24" || sc.Address != "10.10.0.254/24" || sc.DNS != "10.0.0.1, corp.lan" {
		t.Errorf("interface: %+v", sc)
	}
	if got := sc.Peers["SITE="]; got.Endpoint != "branch.example.com:51820" || got.Keepalive != 15 {
		t.Errorf("site peer: %+v", got)
	}
	if got := sc.Peers["ROAD="]; got.Endpoint != "" || got.Keepalive != 0 {
		t.Errorf("road warrior: %+v", got)
	}
}
