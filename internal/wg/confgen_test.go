package wg

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestSetupServerConfConvertsExisting(t *testing.T) {
	secrets, dir := newSecrets(t)
	cfgDir := filepath.Join(dir, "etc")
	os.MkdirAll(cfgDir, 0700)
	kp, site := mustKP(t), mustKP(t)
	existing := `# managed by admin
[Interface]
PrivateKey = SERVERKEY
Address = 10.10.0.254/24
ListenPort = 51820
MTU = 1380
PostUp = /usr/local/bin/my-firewall up

# alice
[Peer]
PublicKey = ` + kp.PublicKey + `
AllowedIPs = 10.10.0.2/32

# branch office (added by hand)
[Peer]
PublicKey = ` + site.PublicKey + `
Endpoint = branch.example.com:51820
AllowedIPs = 10.20.0.0/24
PersistentKeepalive = 15
`
	confPath := filepath.Join(cfgDir, "wg0.conf")
	os.WriteFile(confPath, []byte(existing), 0600)
	secrets.Set("p1", &model.Secret{PresharedKey: kp.PresharedKey})
	iface := &model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", ListenPort: 51820, Peers: []model.Peer{
		{ID: "p1", Name: "alice", PublicKey: kp.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true},
	}}
	o := SetupOptions{ConfigDir: cfgDir, DataDir: dir}
	res, err := SetupServerConf(o, "wg0", iface, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.RemovedPeers != 1 || res.ManualPeers != 1 || !res.AddconfAdded || res.Backup == "" {
		t.Errorf("unexpected result %+v", res)
	}
	out, _ := os.ReadFile(confPath)
	s := string(out)
	for _, want := range []string{"# managed by admin", "Address = 10.10.0.254/24", "MTU = 1380", "PostUp = /usr/local/bin/my-firewall up",
		"PostUp = wg addconf %i " + filepath.Join(dir, "wg0.peers"), "# branch office (added by hand)", "Endpoint = branch.example.com:51820"} {
		if !strings.Contains(s, want) {
			t.Errorf("server conf missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, kp.PublicKey) || strings.Contains(s, "# alice") {
		t.Errorf("managed peer must move to the peers file:\n%s", s)
	}
	if strings.Index(s, "wg addconf") > strings.Index(s, "[Peer]") {
		t.Errorf("addconf line must be in [Interface]:\n%s", s)
	}
	peersFile, _ := os.ReadFile(filepath.Join(dir, "wg0.peers"))
	if !strings.Contains(string(peersFile), "PresharedKey = "+kp.PresharedKey) {
		t.Errorf("peers file missing PSK:\n%s", peersFile)
	}
	if b, _ := os.ReadFile(res.Backup); string(b) != existing {
		t.Error("backup does not contain the original file")
	}

	// Idempotent.
	res, err = SetupServerConf(o, "wg0", iface, secrets)
	if err != nil || res.Changed || res.AddconfAdded {
		t.Fatalf("second run changed the file: %+v %v", res, err)
	}
}

func TestSetupServerConfNewFile(t *testing.T) {
	secrets, dir := newSecrets(t)
	kp := mustKP(t)
	secrets.Set("server-wg0", &model.Secret{PrivateKey: kp.PrivateKey})
	iface := &model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", ListenPort: 51820}
	cfgDir := filepath.Join(dir, "etc")

	o := SetupOptions{ConfigDir: cfgDir, DataDir: dir}
	if _, err := SetupServerConf(o, "wg0", iface, secrets); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(filepath.Join(cfgDir, "wg0.conf"))
	if strings.Contains(string(out), "iptables") || !strings.Contains(string(out), "PostUp = wg addconf %i ") ||
		!strings.Contains(string(out), "Address = 10.10.0.1/24") || !strings.Contains(string(out), "PrivateKey = "+kp.PrivateKey) {
		t.Errorf("unexpected new server conf:\n%s", out)
	}
	if fi, _ := os.Stat(filepath.Join(cfgDir, "wg0.conf")); fi.Mode().Perm() != 0600 {
		t.Errorf("server conf mode %v, want 0600", fi.Mode().Perm())
	}
	os.Remove(filepath.Join(cfgDir, "wg0.conf"))

	o.NATInterface = "ens3"
	if _, err := SetupServerConf(o, "wg0", iface, secrets); err != nil {
		t.Fatal(err)
	}
	out, _ = os.ReadFile(filepath.Join(cfgDir, "wg0.conf"))
	if !strings.Contains(string(out), "-o ens3 -j MASQUERADE") {
		t.Errorf("NAT rules missing:\n%s", out)
	}
	os.Remove(filepath.Join(cfgDir, "wg0.conf"))
	o.NATInterface = "eth0; reboot"
	if _, err := SetupServerConf(o, "wg0", iface, secrets); err == nil {
		t.Fatal("expected error for invalid NAT interface")
	}
	if _, err := SetupServerConf(SetupOptions{ConfigDir: cfgDir, DataDir: "/var/lib/wg manage"}, "wg0", iface, secrets); err == nil {
		t.Fatal("expected error for unsafe peers file path")
	}
}

// The service only writes the hook-free peers file; it contains active
// peers only and nothing that wg-quick would execute.
func TestPeersFile(t *testing.T) {
	secrets, dir := newSecrets(t)
	a, b, c := mustKP(t), mustKP(t), mustKP(t)
	secrets.Set("p1", &model.Secret{PrivateKey: a.PrivateKey, PresharedKey: a.PresharedKey})
	past := time.Now().Add(-time.Hour)
	iface := &model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", ListenPort: 51820, Peers: []model.Peer{
		{ID: "p1", Name: "alice", PublicKey: a.PublicKey, AllowedIPs: "10.10.0.2/32, 192.168.50.0/24", Enabled: true},
		{ID: "p2", Name: "off", PublicKey: b.PublicKey, AllowedIPs: "10.10.0.3/32", Enabled: false},
		{ID: "p3", Name: "expired", PublicKey: c.PublicKey, AllowedIPs: "10.10.0.4/32", Enabled: true, ExpiresAt: &past},
		{ID: "p4", Name: "site", PublicKey: mustKP(t).PublicKey, AllowedIPs: "10.20.0.0/24", Enabled: true, Endpoint: "[2001:db8::1]:51820", PersistentKeepalive: 15},
	}}
	if err := SyncPeersFile(dir, "wg0", iface, secrets); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(filepath.Join(dir, "wg0.peers"))
	s := string(out)
	for _, want := range []string{"# alice", "PresharedKey = " + a.PresharedKey, "AllowedIPs = 10.10.0.2/32, 192.168.50.0/24",
		"Endpoint = [2001:db8::1]:51820", "PersistentKeepalive = 15", "PersistentKeepalive = 25"} {
		if !strings.Contains(s, want) {
			t.Errorf("peers file missing %q:\n%s", want, s)
		}
	}
	for _, bad := range []string{b.PublicKey, c.PublicKey, "[Interface]", "PostUp", "PrivateKey"} {
		if strings.Contains(s, bad) {
			t.Errorf("peers file must not contain %q:\n%s", bad, s)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, "wg0.peers")); fi.Mode().Perm() != 0600 {
		t.Errorf("peers file mode %v, want 0600", fi.Mode().Perm())
	}

	// Injection attempts.
	iface.Peers = []model.Peer{{ID: "p1", Name: "x\nPostUp = touch /tmp/pwned", PublicKey: a.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true}}
	if err := SyncPeersFile(dir, "wg0", iface, secrets); err != nil {
		t.Fatal(err)
	}
	if out, _ := os.ReadFile(filepath.Join(dir, "wg0.peers")); strings.Contains(string(out), "pwned") {
		t.Fatalf("peer name injected:\n%s", out)
	}
	for _, mut := range []func(*model.Peer){
		func(p *model.Peer) { p.AllowedIPs = "10.10.0.2/32\nPostUp = id" },
		func(p *model.Peer) { p.Endpoint = "[fe80::1%x\nPostUp = id]:1" },
	} {
		p := iface.Peers[0]
		p.Name = "ok"
		mut(&p)
		bad := *iface
		bad.Peers = []model.Peer{p}
		if err := SyncPeersFile(dir, "wg0", &bad, secrets); err == nil {
			t.Errorf("injection accepted: %+v", p)
		}
	}
	if err := SyncPeersFile(dir, "../evil", iface, secrets); err == nil {
		t.Fatal("expected error for path traversal interface name")
	}
}

// Regression (finding 3): when secrets cannot be decrypted (wrong
// master_secret, permissions), the peers file must not be rewritten without
// PresharedKey.
func TestPeersFileKeepsPSKWhenSecretsUnreadable(t *testing.T) {
	secrets, dir := newSecrets(t)
	kp := mustKP(t)
	secrets.Set("p1", &model.Secret{PresharedKey: kp.PresharedKey})
	iface := &model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "p1", Name: "alice", PublicKey: kp.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true},
	}}
	if err := SyncPeersFile(dir, "wg0", iface, secrets); err != nil {
		t.Fatal(err)
	}
	wrong, _ := store.NewSecretStore(dir, strings.Repeat("x", 64))
	if err := SyncPeersFile(dir, "wg0", iface, wrong); !errors.Is(err, ErrSecretsUnavailable) {
		t.Fatalf("wrong master_secret: got %v, want ErrSecretsUnavailable", err)
	}
	out, _ := os.ReadFile(filepath.Join(dir, "wg0.peers"))
	if !strings.Contains(string(out), "PresharedKey = "+kp.PresharedKey) {
		t.Fatalf("PSK lost after failed sync:\n%s", out)
	}

	// Same for the admin config download: not "imported peer", but an error.
	secrets.Set("p1", &model.Secret{PrivateKey: kp.PrivateKey, PresharedKey: kp.PresharedKey})
	iface.ServerPublicKey, iface.Endpoint = kp.PublicKey, "vpn.example.com:51820"
	if _, _, err := ClientConfig(iface, "p1", wrong, NewDegradedManager("test")); !errors.Is(err, ErrSecretsUnavailable) {
		t.Fatalf("ClientConfig with unreadable secrets: got %v", err)
	}
	if _, _, err := ClientConfig(iface, "p1", secrets, NewDegradedManager("test")); err != nil {
		t.Fatal(err)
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

// Regression (finding 1): an IPv6 zone may contain a newline; it must never
// reach the client config, even when stored in peers.yaml directly.
func TestRenderClientConfIPv6ZoneInjection(t *testing.T) {
	kp := mustKP(t)
	peer := &model.Peer{AllowedIPs: "10.10.0.5/32"}
	sec := &model.Secret{PrivateKey: kp.PrivateKey}
	for _, iface := range []*model.Interface{
		{DNS: "fe80::1%x\nPostUp = touch /tmp/pwned", Endpoint: "vpn.example.com:51820"},
		{DNS: "1.1.1.1", Endpoint: "[fe80::1%x\nPostUp = touch /tmp/pwned]:51820"},
	} {
		if conf, err := RenderClientConf(iface, peer, sec, kp.PublicKey); err == nil {
			t.Errorf("zone injection rendered:\n%s", conf)
		}
	}
	iface := &model.Interface{Subnet: "10.10.0.0/24", DNS: "10.0.0.1, corp.lan", Endpoint: "[2001:db8::1]:51820"}
	peer.AllowedIPs = "192.168.1.0/24, 10.10.0.5/32" // kernel order: tunnel address second
	conf, err := RenderClientConf(iface, peer, sec, kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DNS = 10.0.0.1, corp.lan", "Endpoint = [2001:db8::1]:51820", "Address = 10.10.0.5/32\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q:\n%s", want, conf)
		}
	}
}

// Whatever DNS/Endpoint the validators let through, the client config has
// exactly the expected keys.
func FuzzRenderClientConf(f *testing.F) {
	f.Add("1.1.1.1", "vpn.example.com:51820")
	f.Add("fe80::1%x\nPostUp = id", "[fe80::1%x\nPostUp=id]:1")
	f.Add("10.0.0.1, corp.lan", "[2001:db8::1]:51820")
	kp, _ := GenerateKeyPair()
	f.Fuzz(func(t *testing.T, dns, endpoint string) {
		iface := &model.Interface{Subnet: "10.10.0.0/24", DNS: dns, Endpoint: endpoint}
		conf, err := RenderClientConf(iface, &model.Peer{AllowedIPs: "10.10.0.5/32"}, &model.Secret{PrivateKey: kp.PrivateKey}, kp.PublicKey)
		if err != nil {
			return
		}
		allowed := map[string]bool{"privatekey": true, "address": true, "dns": true, "publickey": true, "endpoint": true, "allowedips": true, "persistentkeepalive": true}
		for _, line := range strings.Split(conf, "\n") {
			t := strings.TrimSpace(line)
			if t == "" || t == "[Interface]" || t == "[Peer]" {
				continue
			}
			if strings.HasPrefix(t, "# ") && !strings.Contains(t, "=") {
				continue // route mode explanation (constant text)
			}
			k, _, ok := strings.Cut(t, "=")
			if !ok || !allowed[strings.ToLower(strings.TrimSpace(k))] {
				panic("unexpected line in client config: " + line)
			}
		}
		if strings.Count(conf, "[") != 2+strings.Count(endpoint, "[") {
			panic("unexpected section in client config:\n" + conf)
		}
	})
}

func TestSetupServerConfRefusesForeignServerKey(t *testing.T) {
	secrets, dir := newSecrets(t)
	cfgDir := filepath.Join(dir, "etc")
	os.MkdirAll(cfgDir, 0700)
	own, foreign := mustKP(t), mustKP(t)
	confPath := filepath.Join(cfgDir, "wg1.conf")
	existing := "[Interface]\nPrivateKey = " + foreign.PrivateKey + "\nListenPort = 51821\nAddress = 10.20.0.1/24\n"
	os.WriteFile(confPath, []byte(existing), 0600)
	iface := &model.Interface{Name: "wg1", Subnet: "10.20.0.0/24", ListenPort: 51821, ServerPublicKey: own.PublicKey}
	o := SetupOptions{ConfigDir: cfgDir, DataDir: dir}

	if _, err := SetupServerConf(o, "wg1", iface, secrets); !errors.Is(err, ErrServerKeyMismatch) {
		t.Fatalf("want ErrServerKeyMismatch, got %v", err)
	}
	if b, _ := os.ReadFile(confPath); string(b) != existing {
		t.Error("a config with a foreign key must not be modified")
	}

	// The matching key is converted as before.
	iface.ServerPublicKey = foreign.PublicKey
	if res, err := SetupServerConf(o, "wg1", iface, secrets); err != nil || !res.Changed {
		t.Fatalf("matching key: %+v %v", res, err)
	}
}
