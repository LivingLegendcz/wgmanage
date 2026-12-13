package wg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

type recordingMgr struct {
	degradedManager
	added int
}

func (r *recordingMgr) AddPeer(string, PeerConfig) error { r.added++; return nil }

// In degraded mode (no wgctrl) the reconciler must not try to add every peer
// on each run, and must not report that as an error.
func TestReconcileDegradedMode(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "peers.yaml"), []byte(`interfaces:
  wg0:
    name: wg0
    subnet: 10.10.0.0/24
    listen_port: 51820
    endpoint: vpn.example.com:51820
    peers:
      - id: p1
        name: alice
        public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        allowed_ips: 10.10.0.2/32
        enabled: true
`), 0644)
	secrets, _ := store.NewSecretStore(dir, testMaster)
	mgr := &recordingMgr{degradedManager: degradedManager{reason: "test"}}
	r := NewReconciler(mgr, store.NewPeerStore(dir), secrets, dir)
	if err := r.Reconcile(); err != nil {
		t.Fatalf("degraded reconcile returned error: %v", err)
	}
	if mgr.added != 0 {
		t.Fatalf("degraded reconcile tried to add %d peers", mgr.added)
	}
}

// fakeKernel is an in-memory WireGuard device.
type fakeKernel struct {
	degradedManager
	peers map[string]PeerStats
	adds  int
}

func (f *fakeKernel) AddPeer(_ string, pc PeerConfig) error {
	f.adds++
	f.peers[pc.PublicKey] = PeerStats{PublicKey: pc.PublicKey, AllowedIPs: strings.Split(pc.AllowedIP, ","),
		PresharedKey: pc.PresharedKey, Keepalive: time.Duration(pc.Keepalive) * time.Second, Endpoint: pc.Endpoint}
	return nil
}
func (f *fakeKernel) RemovePeer(_, k string) error { delete(f.peers, k); return nil }
func (f *fakeKernel) Stats(string) ([]PeerStats, error) {
	var out []PeerStats
	for _, p := range f.peers {
		out = append(out, p)
	}
	return out, nil
}

func TestReconcileUpdatesAndKeepsManualPeers(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	alice, bob, manual := mustKP(t), mustKP(t), mustKP(t)
	secrets.Set("a", &model.Secret{PresharedKey: alice.PresharedKey})
	past := time.Now().Add(-time.Minute)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "a", Name: "alice", PublicKey: alice.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true},
		{ID: "b", Name: "bob", PublicKey: bob.PublicKey, AllowedIPs: "10.10.0.3/32", Enabled: true, ExpiresAt: &past},
	}})
	k := &fakeKernel{peers: map[string]PeerStats{
		// Hand-configured site-to-site peer from the root-owned wg0.conf.
		manual.PublicKey: {PublicKey: manual.PublicKey, AllowedIPs: []string{"10.20.0.0/24"}},
		// Expired peer still in the kernel (interface was down when it expired).
		bob.PublicKey: {PublicKey: bob.PublicKey, AllowedIPs: []string{"10.10.0.3/32"}},
	}}
	// An earlier run managed bob (a key in the kernel that was never managed
	// is a hand-configured peer and is left alone).
	if err := WriteManagedKeys(dir, "wg0", []byte("PublicKey = "+bob.PublicKey+"\n")); err != nil {
		t.Fatal(err)
	}
	r := NewReconciler(k, peers, secrets, dir)
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.peers[manual.PublicKey]; !ok {
		t.Fatal("hand-configured peer was removed from the kernel")
	}
	if _, ok := k.peers[bob.PublicKey]; ok {
		t.Fatal("expired peer stayed in the kernel")
	}
	if got := k.peers[alice.PublicKey]; got.PresharedKey != alice.PresharedKey {
		t.Fatalf("alice not configured with PSK: %+v", got)
	}

	// Changed AllowedIPs and removed PSK in peers.yaml reach the kernel.
	peers.UpdatePeer("wg0", "a", func(p *model.Peer) error { p.AllowedIPs = "10.10.0.2/32, 192.168.7.0/24"; return nil })
	secrets.Set("a", &model.Secret{})
	k.adds = 0
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := k.peers[alice.PublicKey]; k.adds != 1 || len(got.AllowedIPs) != 2 || got.PresharedKey != "" {
		t.Fatalf("update not applied (adds=%d): %+v", k.adds, got)
	}
	// In sync → no further changes.
	k.adds = 0
	r.Reconcile()
	if k.adds != 0 {
		t.Fatalf("in-sync peer reconfigured %d times", k.adds)
	}

	// Peer deleted from peers.yaml (by hand or by the CLI) → removed.
	peers.DeletePeer("wg0", "a")
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.peers[alice.PublicKey]; ok {
		t.Fatal("deleted peer stayed in the kernel")
	}
	if _, ok := k.peers[manual.PublicKey]; !ok {
		t.Fatal("hand-configured peer was removed from the kernel")
	}
}

// A fresh service process knows which peers it managed from the peers file.
func TestReconcileRemovesPeerDeletedWhileStopped(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	gone := mustKP(t)
	iface := model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "g", Name: "gone", PublicKey: gone.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true}}}
	if err := SyncPeersFile(dir, "wg0", &iface, secrets); err != nil {
		t.Fatal(err)
	}
	iface.Peers = nil
	peers.AddInterface("wg0", iface)
	k := &fakeKernel{peers: map[string]PeerStats{gone.PublicKey: {PublicKey: gone.PublicKey}}}
	if err := NewReconciler(k, peers, secrets, dir).Reconcile(); err != nil {
		t.Fatal(err)
	}
	if len(k.peers) != 0 {
		t.Fatal("peer deleted while the service was stopped stayed in the kernel")
	}
}

// Unreadable secrets: never configure the peer without its PSK.
func TestReconcileSecretsUnreadable(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	a := mustKP(t)
	secrets.Set("a", &model.Secret{PresharedKey: a.PresharedKey})
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "a", Name: "alice", PublicKey: a.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true}}})
	wrong, _ := store.NewSecretStore(dir, strings.Repeat("y", 64))
	k := &fakeKernel{peers: map[string]PeerStats{}}
	if err := NewReconciler(k, peers, wrong, dir).Reconcile(); err == nil {
		t.Fatal("expected an error")
	}
	if k.adds != 0 {
		t.Fatal("peer added without its PSK")
	}
}

func TestMonitorExpiresPeerWhenInterfaceDown(t *testing.T) {
	dir := t.TempDir()
	peers := store.NewPeerStore(dir)
	tokens := store.NewTokenStore(dir)
	past := time.Now().Add(-time.Minute)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "a", Name: "alice", PublicKey: mustKP(t).PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true, ExpiresAt: &past}}})
	if _, _, err := tokens.Issue("a", testMaster, time.Hour); err != nil {
		t.Fatal(err)
	}
	m := &Monitor{Mgr: NewDegradedManager("interface down"), Peers: peers, Tokens: tokens}
	m.RunCycle(time.Now())
	pf, _ := peers.Load()
	if pf.Interfaces["wg0"].Peers[0].Enabled {
		t.Fatal("expired peer still enabled")
	}
	toks, _ := tokens.ForPeer("a")
	if len(toks) != 1 || !toks[0].Used {
		t.Fatalf("token of expired peer not revoked: %+v", toks)
	}
}
