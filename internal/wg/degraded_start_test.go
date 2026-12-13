package wg

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// switchKernel is a fakeKernel whose interface can be down.
type switchKernel struct {
	fakeKernel
	down bool
}

func (s *switchKernel) Stats(i string) ([]PeerStats, error) {
	if s.down {
		return nil, errors.New("no such device")
	}
	return s.fakeKernel.Stats(i)
}

func fileHas(t *testing.T, path, key string) bool {
	t.Helper()
	b, _ := os.ReadFile(path)
	return strings.Contains(string(b), key)
}

// The service starts while wg0 is down and has never seen it: a
// client-supplied key is refused, a hand-edited peer with the key of a
// hand-configured peer is not taken over, and when wg-quick brings the
// interface up the hand-configured peer stays untouched.
func TestDegradedStartDoesNotTakeOverHandPeer(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24"})
	hand := mustKP(t)
	k := &switchKernel{fakeKernel: fakeKernel{peers: map[string]PeerStats{}}, down: true}
	r := NewReconciler(k, peers, secrets, dir)
	r.Reconcile()
	if err := r.CheckClientKey("wg0", hand.PublicKey); !errors.Is(err, ErrKernelStateUnknown) {
		t.Fatalf("client key while the kernel is unknown: want ErrKernelStateUnknown, got %v", err)
	}

	evil := mustKP(t)
	secrets.Set("e", &model.Secret{PresharedKey: evil.PresharedKey})
	if _, err := peers.AddPeerAutoIP("wg0", model.Peer{ID: "e", Name: "evil", PublicKey: hand.PublicKey, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r.SyncConf("wg0")
	r.Reconcile()
	if fileHas(t, ManagedKeysPath(dir, "wg0"), hand.PublicKey) {
		t.Fatal("hand key recorded as managed while the kernel was unknown")
	}
	if fileHas(t, PeersFilePath(dir, "wg0"), hand.PublicKey) {
		t.Fatal("hand key written to the peers file while the kernel was unknown")
	}

	// wg-quick up: the hand-configured peer of wg0.conf appears.
	k.down = false
	handStats := PeerStats{PublicKey: hand.PublicKey, AllowedIPs: []string{"10.20.0.0/24"}, PresharedKey: hand.PresharedKey}
	k.peers[hand.PublicKey] = handStats
	r.Reconcile()
	if got := k.peers[hand.PublicKey]; got.PresharedKey != hand.PresharedKey || got.AllowedIPs[0] != "10.20.0.0/24" {
		t.Fatalf("hand-configured peer changed: %+v", got)
	}
	peers.UpdatePeer("wg0", "e", func(p *model.Peer) error { p.Enabled = false; return nil })
	r.Reconcile()
	if _, ok := k.peers[hand.PublicKey]; !ok {
		t.Fatal("hand-configured peer removed after the declared peer was disabled")
	}
}

// Hand-configured keys seen once are saved, so that a restart while the
// interface is down still refuses them; other client keys are accepted.
func TestForeignKeysSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24"})
	hand := mustKP(t)
	k := &switchKernel{fakeKernel: fakeKernel{peers: map[string]PeerStats{
		hand.PublicKey: {PublicKey: hand.PublicKey, AllowedIPs: []string{"10.20.0.0/24"}},
	}}}
	if err := NewReconciler(k, peers, secrets, dir).Reconcile(); err != nil {
		t.Fatal(err)
	}
	if !fileHas(t, ForeignKeysPath(dir, "wg0"), hand.PublicKey) {
		t.Fatal("hand key not saved")
	}

	k.down = true
	r := NewReconciler(k, peers, secrets, dir) // restart while wg0 is down
	if err := r.CheckClientKey("wg0", hand.PublicKey); !errors.Is(err, ErrHandConfiguredKey) {
		t.Fatalf("hand key after restart: want ErrHandConfiguredKey, got %v", err)
	}
	other := mustKP(t)
	if err := r.CheckClientKey("wg0", other.PublicKey); err != nil {
		t.Fatalf("other key after restart: %v", err)
	}
	// A peer added while down is taken over only once the kernel is read.
	secrets.Set("n", &model.Secret{PresharedKey: other.PresharedKey})
	if _, err := peers.AddPeerAutoIP("wg0", model.Peer{ID: "n", Name: "new", PublicKey: other.PublicKey, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r.SyncConf("wg0")
	if fileHas(t, PeersFilePath(dir, "wg0"), other.PublicKey) {
		t.Fatal("peer added while down written to the peers file before the kernel was read")
	}
	k.down = false
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.peers[other.PublicKey]; !ok || !fileHas(t, PeersFilePath(dir, "wg0"), other.PublicKey) {
		t.Fatal("peer added while down not configured once the interface is up")
	}
}

// The saved foreign keys can be stale: a hand-configured peer added to
// wg0.conf while the interface was down is not in them. Its key, accepted
// while down (claim link or hand-edited peers.yaml), is not taken over when
// wg-quick brings the interface up.
func TestStaleForeignKeysDoNotHandOverNewHandPeer(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24"})
	// Saved by an earlier run, before the admin added the new hand peer.
	if err := WriteForeignKeys(dir, "wg0", []byte(keysContent(foreignKeysHeader, map[string]bool{}))); err != nil {
		t.Fatal(err)
	}
	hand := mustKP(t)
	k := &switchKernel{fakeKernel: fakeKernel{peers: map[string]PeerStats{}}, down: true}
	r := NewReconciler(k, peers, secrets, dir)
	r.Reconcile()
	if err := r.CheckClientKey("wg0", hand.PublicKey); err != nil {
		t.Fatalf("stale snapshot cannot know the new hand key: %v", err)
	}
	evil := mustKP(t)
	secrets.Set("e", &model.Secret{PresharedKey: evil.PresharedKey})
	if _, err := peers.AddPeerAutoIP("wg0", model.Peer{ID: "e", Name: "evil", PublicKey: hand.PublicKey, Enabled: true, KeyOrigin: model.KeyOriginClient}); err != nil {
		t.Fatal(err)
	}
	r.SyncConf("wg0")
	if fileHas(t, ManagedKeysPath(dir, "wg0"), hand.PublicKey) || fileHas(t, PeersFilePath(dir, "wg0"), hand.PublicKey) {
		t.Fatal("key taken over while the kernel could not be read")
	}

	// wg-quick up loads the new hand peer from wg0.conf.
	k.down = false
	k.peers[hand.PublicKey] = PeerStats{PublicKey: hand.PublicKey, AllowedIPs: []string{"10.20.0.0/24"}, PresharedKey: hand.PresharedKey}
	r.Reconcile()
	if got := k.peers[hand.PublicKey]; got.PresharedKey != hand.PresharedKey || got.AllowedIPs[0] != "10.20.0.0/24" {
		t.Fatalf("hand-configured peer changed: %+v", got)
	}
	peers.UpdatePeer("wg0", "e", func(p *model.Peer) error { p.Enabled = false; return nil })
	r.Reconcile()
	if _, ok := k.peers[hand.PublicKey]; !ok {
		t.Fatal("hand-configured peer removed after the declared peer was disabled")
	}
}

// Without any knowledge of the kernel, a peer added while the interface is
// down is configured once the interface is up.
func TestPeerAddedWhileUnknownIsConfiguredWhenUp(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24"})
	k := &switchKernel{fakeKernel: fakeKernel{peers: map[string]PeerStats{}}, down: true}
	r := NewReconciler(k, peers, secrets, dir)
	kp := mustKP(t)
	secrets.Set("n", &model.Secret{PresharedKey: kp.PresharedKey})
	if _, err := peers.AddPeerAutoIP("wg0", model.Peer{ID: "n", Name: "new", PublicKey: kp.PublicKey, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r.SyncConf("wg0")
	k.down = false
	if err := r.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if got, ok := k.peers[kp.PublicKey]; !ok || got.PresharedKey != kp.PresharedKey {
		t.Fatalf("peer not configured once the interface is up: %+v", got)
	}
	if !fileHas(t, PeersFilePath(dir, "wg0"), kp.PublicKey) {
		t.Fatal("peer missing from the peers file once the interface is up")
	}
}

// The interface comes up between SyncConf (kernel unreadable, key not taken
// over) and the handler's direct kernel add. The handler adds only managed
// keys, so the reconcile takes the peer over, and disabling it removes it.
func TestUpBetweenSyncAndAddKeepsPeerManaged(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24"})
	k := &switchKernel{fakeKernel: fakeKernel{peers: map[string]PeerStats{}}}
	r := NewReconciler(k, peers, secrets, dir)
	r.Reconcile()
	k.down = true
	kp := mustKP(t)
	secrets.Set("n", &model.Secret{PresharedKey: kp.PresharedKey})
	p := model.Peer{ID: "n", Name: "new", PublicKey: kp.PublicKey, Enabled: true}
	ip, _ := peers.AddPeerAutoIP("wg0", p)
	p.AllowedIPs = ip
	r.SyncConf("wg0")
	k.down = false                        // wg-quick up finishes here
	if r.IsManaged("wg0", kp.PublicKey) { // what the handlers check before AddPeer
		t.Fatal("key managed although the kernel could not be read")
	}
	if err := r.Reconcile(); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, ok := k.peers[kp.PublicKey]; !ok || !r.IsManaged("wg0", kp.PublicKey) {
		t.Fatal("peer not taken over by the reconcile")
	}
	peers.UpdatePeer("wg0", "n", func(p *model.Peer) error { p.Enabled = false; return nil })
	r.Reconcile()
	if _, ok := k.peers[kp.PublicKey]; ok {
		t.Fatal("disabled peer stayed in the kernel")
	}
}
