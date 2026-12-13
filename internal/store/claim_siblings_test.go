package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// Claiming one link of a peer invalidates the peer's other unused links,
// but not the links of other peers.
func TestClaimRevokesSiblingTokens(t *testing.T) {
	ts := store.NewTokenStore(t.TempDir())
	a1, _, _ := ts.Issue("a", testMaster, time.Hour)
	a2, _, _ := ts.Issue("a", testMaster, time.Hour)
	b1, _, _ := ts.Issue("b", testMaster, time.Hour)

	if _, ok, err := ts.Claim(a1); err != nil || !ok {
		t.Fatalf("claim a1: %v %v", ok, err)
	}
	if _, ok, _ := ts.Claim(a2); ok {
		t.Fatal("sibling link still claimable after the peer was claimed")
	}
	if _, ok, _ := ts.Claim(b1); !ok {
		t.Fatal("link of another peer was revoked")
	}
}

// ReplacePeerKey changes nothing when the peer's key is no longer the one the
// caller validated against (e.g. an admin rotated it meanwhile).
func TestReplacePeerKeyChecksExpectedKey(t *testing.T) {
	dir := t.TempDir()
	ps := store.NewPeerStore(dir)
	if err := ps.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "a", Name: "a", PublicKey: "rotatedKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", AllowedIPs: "10.10.0.2/32", Enabled: true},
	}}); err != nil {
		t.Fatal(err)
	}
	_, _, err := ps.ReplacePeerKey("wg0", "a", "oldKeyBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", "claimKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", model.KeyOriginClient)
	if !errors.Is(err, store.ErrPeerKeyChanged) {
		t.Fatalf("want ErrPeerKeyChanged, got %v", err)
	}
	pf, _ := ps.Load()
	if k := pf.Interfaces["wg0"].Peers[0].PublicKey; k != "rotatedKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
		t.Fatalf("key changed to %s", k)
	}
}
