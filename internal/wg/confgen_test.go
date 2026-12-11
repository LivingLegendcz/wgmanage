package wg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

const testMaster = "412e7967dbac39cd0dab75e53c1eaef9e40d79103be0250ff716b535909afe2e"

func newSecrets(t *testing.T) (*store.SecretStore, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := store.NewSecretStore(dir, testMaster)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func mustKP(t *testing.T) KeyPair {
	t.Helper()
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func TestSyncServerConfPreservesInterfaceSection(t *testing.T) {
	secrets, dir := newSecrets(t)
	existing := `# managed by admin
[Interface]
PrivateKey = SERVERKEY
Address = 10.10.0.254/24
ListenPort = 51820
MTU = 1380
PostUp = /usr/local/bin/my-firewall up

# old-peer
[Peer]
PublicKey = OLD
AllowedIPs = 10.10.0.9/32
`
	os.WriteFile(filepath.Join(dir, "wg0.conf"), []byte(existing), 0600)

	kp := mustKP(t)
	secrets.Set("p1", &model.Secret{PresharedKey: kp.PresharedKey}) // imported peer: PSK only
	iface := &model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", ListenPort: 51820, Peers: []model.Peer{
		{ID: "p1", Name: "alice", PublicKey: kp.PublicKey, AllowedIPs: "10.10.0.2/32, 192.168.50.0/24", Enabled: true},
		{ID: "p2", Name: "off", PublicKey: "DISABLED", AllowedIPs: "10.10.0.3/32", Enabled: false},
	}}
	if err := SyncServerConf(dir, "wg0", iface, secrets, ""); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(filepath.Join(dir, "wg0.conf"))
	s := string(out)
	for _, want := range []string{"# managed by admin", "Address = 10.10.0.254/24", "MTU = 1380", "PostUp = /usr/local/bin/my-firewall up",
		"PresharedKey = " + kp.PresharedKey, "AllowedIPs = 10.10.0.2/32, 192.168.50.0/24", "# alice"} {
		if !strings.Contains(s, want) {
			t.Errorf("server conf missing %q:\n%s", want, s)
		}
	}
	for _, bad := range []string{"OLD", "old-peer", "DISABLED", "eth0"} {
		if strings.Contains(s, bad) {
			t.Errorf("server conf must not contain %q:\n%s", bad, s)
		}
	}
	if strings.Count(s, "[Interface]") != 1 {
		t.Errorf("expected exactly one [Interface]:\n%s", s)
	}
}

func TestSyncServerConfNewFile(t *testing.T) {
	secrets, dir := newSecrets(t)
	kp := mustKP(t)
	secrets.Set("server-wg0", &model.Secret{PrivateKey: kp.PrivateKey})
	iface := &model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", ListenPort: 51820}

	if err := SyncServerConf(dir, "wg0", iface, secrets, ""); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(filepath.Join(dir, "wg0.conf"))
	if strings.Contains(string(out), "PostUp") {
		t.Errorf("no NAT interface configured → no PostUp expected:\n%s", out)
	}
	os.Remove(filepath.Join(dir, "wg0.conf"))

	if err := SyncServerConf(dir, "wg0", iface, secrets, "ens3"); err != nil {
		t.Fatal(err)
	}
	out, _ = os.ReadFile(filepath.Join(dir, "wg0.conf"))
	if !strings.Contains(string(out), "-o ens3 -j MASQUERADE") || !strings.Contains(string(out), "Address = 10.10.0.1/24") {
		t.Errorf("unexpected new server conf:\n%s", out)
	}
}

func TestSyncServerConfInjection(t *testing.T) {
	secrets, dir := newSecrets(t)
	kp := mustKP(t)
	secrets.Set("server-wg0", &model.Secret{PrivateKey: kp.PrivateKey})

	// Name with newline (e.g. via CLI before validation existed) → comment is replaced.
	iface := &model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", ListenPort: 51820, Peers: []model.Peer{
		{ID: "p1", Name: "x\nPostUp = touch /tmp/pwned", PublicKey: kp.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true},
	}}
	if err := SyncServerConf(dir, "wg0", iface, secrets, ""); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(filepath.Join(dir, "wg0.conf"))
	if strings.Contains(string(out), "pwned") {
		t.Fatalf("peer name injected into server conf:\n%s", out)
	}

	// Injected AllowedIPs → hard error, nothing written.
	iface.Peers[0].AllowedIPs = "10.10.0.2/32\nPostUp = id"
	if err := SyncServerConf(dir, "wg0", iface, secrets, ""); err == nil {
		t.Fatal("expected error for injected AllowedIPs")
	}

	// Path traversal in interface name.
	if err := SyncServerConf(dir, "../evil", iface, secrets, ""); err == nil {
		t.Fatal("expected error for path traversal interface name")
	}
	os.Remove(filepath.Join(dir, "wg0.conf"))
	iface.Peers = nil
	if err := SyncServerConf(dir, "wg0", iface, secrets, "eth0; reboot"); err == nil {
		t.Fatal("expected error for invalid NAT interface")
	}
}

func TestRenderClientConf(t *testing.T) {
	kp := mustKP(t)
	iface := &model.Interface{Name: "wg0", DNS: "1.1.1.1", Endpoint: "vpn.example.com:51820"}
	peer := &model.Peer{AllowedIPs: "10.10.0.5/32, 192.168.1.0/24"}
	sec := &model.Secret{PrivateKey: kp.PrivateKey, PresharedKey: kp.PresharedKey}

	conf, err := RenderClientConf(iface, peer, sec, kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PrivateKey = " + kp.PrivateKey, "Address = 10.10.0.5/32\n", "DNS = 1.1.1.1", "Endpoint = vpn.example.com:51820", "PresharedKey = " + kp.PresharedKey} {
		if !strings.Contains(conf, want) {
			t.Errorf("client conf missing %q:\n%s", want, conf)
		}
	}

	for name, mut := range map[string]func(*model.Interface){
		"dns":      func(i *model.Interface) { i.DNS = "1.1.1.1\nPostUp = id" },
		"endpoint": func(i *model.Interface) { i.Endpoint = "x\nPostUp=id:1" },
	} {
		bad := *iface
		mut(&bad)
		if _, err := RenderClientConf(&bad, peer, sec, kp.PublicKey); err == nil {
			t.Errorf("%s injection not rejected", name)
		}
	}
	if _, err := RenderClientConf(iface, peer, &model.Secret{PresharedKey: "x"}, kp.PublicKey); err != ErrNoPrivateKey {
		t.Errorf("missing private key: got %v", err)
	}
}
