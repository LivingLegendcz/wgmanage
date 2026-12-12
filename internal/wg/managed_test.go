package wg

import (
	"errors"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// failingRemove is a kernel whose RemovePeer fails (e.g. a CLI run without
// CAP_NET_ADMIN).
type failingRemove struct{ *fakeKernel }

func (f failingRemove) RemovePeer(string, string) error { return errors.New("operation not permitted") }

// A peer deleted while its removal from the kernel fails must still be
// removed after a restart, although the peers file no longer lists it.
func TestDeletedPeerRemovedAfterFailedRemovalAndRestart(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	gone, manual := mustKP(t), mustKP(t)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "g", Name: "gone", PublicKey: gone.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true}}})
	k := &fakeKernel{peers: map[string]PeerStats{
		manual.PublicKey: {PublicKey: manual.PublicKey, AllowedIPs: []string{"10.20.0.0/24"}},
	}}

	// Running service: the peer is configured.
	if err := NewReconciler(k, peers, secrets, dir).Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.peers[gone.PublicKey]; !ok {
		t.Fatal("peer not configured")
	}

	// Delete with a failing kernel removal; the peers file is rewritten
	// without the key (as the API and CLI delete paths do).
	peers.DeletePeer("wg0", "g")
	r := NewReconciler(failingRemove{k}, peers, secrets, dir)
	r.Reconcile()
	if err := r.SyncConf("wg0"); err != nil {
		t.Fatal(err)
	}
	if ReadPeersFileKeys(PeersFilePath(dir, "wg0"))[gone.PublicKey] {
		t.Fatal("test setup: peers file still lists the deleted key")
	}
	if _, ok := k.peers[gone.PublicKey]; !ok {
		t.Fatal("test setup: removal should have failed")
	}

	// Restart: a fresh reconciler must still treat the key as managed.
	r2 := NewReconciler(k, peers, secrets, dir)
	if err := r2.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.peers[gone.PublicKey]; ok {
		t.Fatal("deleted peer stayed in the kernel after restart")
	}
	if _, ok := k.peers[manual.PublicKey]; !ok {
		t.Fatal("hand-configured peer was removed")
	}
	// Once gone from the kernel, the next reconcile forgets the key.
	if err := r2.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if ReadPeersFileKeys(ManagedKeysPath(dir, "wg0"))[gone.PublicKey] {
		t.Fatal("removed key still listed as managed")
	}
}
