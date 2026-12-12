package store_test

import (
	"testing"
	"time"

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
