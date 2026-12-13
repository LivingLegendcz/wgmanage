package wg

import (
	"os"
	"strings"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// A peer in peers.yaml that declares the public key of a hand-configured
// kernel peer is never configured, never recorded as managed, and never
// removes the hand-configured peer. Once the hand-configured peer is gone,
// the declared peer is taken over normally.
func TestDeclaredKeyOfHandPeerIsNotTakenOver(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	hand := mustKP(t)
	secrets.Set("e", &model.Secret{PresharedKey: mustKP(t).PresharedKey})
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "e", Name: "evil", PublicKey: hand.PublicKey, AllowedIPs: "10.10.0.5/32", Enabled: true},
	}})
	handStats := PeerStats{PublicKey: hand.PublicKey, AllowedIPs: []string{"10.20.0.0/24"}, PresharedKey: hand.PresharedKey}
	k := &fakeKernel{peers: map[string]PeerStats{hand.PublicKey: handStats}}
	r := NewReconciler(k, peers, secrets, dir)

	if err := r.Reconcile(); err == nil || !strings.Contains(err.Error(), "configured by hand") {
		t.Fatalf("want a same-key conflict, got %v", err)
	}
	got := k.peers[hand.PublicKey]
	if k.adds != 0 || got.PresharedKey != hand.PresharedKey || len(got.AllowedIPs) != 1 || got.AllowedIPs[0] != "10.20.0.0/24" {
		t.Fatalf("hand-configured peer was changed (adds=%d): %+v", k.adds, got)
	}
	pf, _ := peers.Load()
	if c, ok := r.IPConflicts("wg0", pf.Interfaces["wg0"])["e"]; !ok || !c.SameKey {
		t.Fatalf("conflict not reported: %+v", c)
	}
	if b, _ := os.ReadFile(ManagedKeysPath(dir, "wg0")); strings.Contains(string(b), hand.PublicKey) {
		t.Fatal("hand-configured key recorded as managed")
	}
	if b, _ := os.ReadFile(PeersFilePath(dir, "wg0")); strings.Contains(string(b), hand.PublicKey) {
		t.Fatal("hand-configured key written to the peers file")
	}
	// SyncConf (used by the API) does not take it over either.
	if err := r.SyncConf("wg0"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(ManagedKeysPath(dir, "wg0")); strings.Contains(string(b), hand.PublicKey) {
		t.Fatal("hand-configured key recorded as managed by SyncConf")
	}

	// Disabling the declared peer must not remove the hand-configured peer.
	peers.UpdatePeer("wg0", "e", func(p *model.Peer) error { p.Enabled = false; return nil })
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.peers[hand.PublicKey]; !ok {
		t.Fatal("hand-configured peer removed after the declared peer was disabled")
	}
	// A restart does not change that.
	r = NewReconciler(k, peers, secrets, dir)
	peers.UpdatePeer("wg0", "e", func(p *model.Peer) error { p.Enabled = true; return nil })
	r.Reconcile()
	if got := k.peers[hand.PublicKey]; got.PresharedKey != hand.PresharedKey {
		t.Fatalf("hand-configured peer changed after restart: %+v", got)
	}

	// The admin removes the hand-configured peer; the declared peer is then managed.
	delete(k.peers, hand.PublicKey)
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := k.peers[hand.PublicKey]; len(got.AllowedIPs) != 1 || got.AllowedIPs[0] != "10.10.0.5/32" {
		t.Fatalf("declared peer not configured after migration: %+v", got)
	}
}

// A peer the API adds (store, SyncConf, then the kernel) stays managed even
// when a reconcile runs before or after the kernel add.
func TestAPIAddedPeerIsManaged(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24"})
	k := &fakeKernel{peers: map[string]PeerStats{}}
	r := NewReconciler(k, peers, secrets, dir)
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	kp := mustKP(t)
	secrets.Set("n", &model.Secret{PresharedKey: kp.PresharedKey})
	p := model.Peer{ID: "n", Name: "new", PublicKey: kp.PublicKey, Enabled: true}
	ip, err := peers.AddPeerAutoIP("wg0", p)
	if err != nil {
		t.Fatal(err)
	}
	p.AllowedIPs = ip
	if err := r.SyncConf("wg0"); err != nil {
		t.Fatal(err)
	}
	k.AddPeer("wg0", PeerConfigFor(&p, &model.Secret{PresharedKey: kp.PresharedKey}))
	if err := r.Reconcile(); err != nil {
		t.Fatalf("API-added peer reported as conflict: %v", err)
	}
	peers.UpdatePeer("wg0", "n", func(p *model.Peer) error { p.Enabled = false; return nil })
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.peers[kp.PublicKey]; ok {
		t.Fatal("disabled API-added peer stayed in the kernel")
	}
}

// Keys that `wgmanage import` records as managed are taken over, also by a
// service that is already running.
func TestImportedKeysAreTakenOver(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	kp := mustKP(t)
	secrets.Set("i", &model.Secret{PresharedKey: kp.PresharedKey})
	k := &fakeKernel{peers: map[string]PeerStats{
		kp.PublicKey: {PublicKey: kp.PublicKey, AllowedIPs: []string{"10.10.0.7/32"}, PresharedKey: kp.PresharedKey},
	}}
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24"})
	r := NewReconciler(k, peers, secrets, dir)
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	// Import declares the kernel peer and records its key.
	if err := peers.SaveBatch(func(pf *store.PeersFile) bool {
		i := pf.Interfaces["wg0"]
		i.Peers = append(i.Peers, model.Peer{ID: "i", Name: "imported", PublicKey: kp.PublicKey, AllowedIPs: "10.10.0.7/32", Enabled: true})
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if err := AddManagedKeys(dir, "wg0", []string{kp.PublicKey}); err != nil {
		t.Fatal(err)
	}
	if err := r.Reconcile(); err != nil {
		t.Fatalf("imported peer reported as conflict: %v", err)
	}
	peers.UpdatePeer("wg0", "i", func(p *model.Peer) error { p.Enabled = false; return nil })
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.peers[kp.PublicKey]; ok {
		t.Fatal("disabled imported peer stayed in the kernel")
	}
}
