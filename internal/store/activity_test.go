package store

import (
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
)

func TestActivityStore(t *testing.T) {
	dir := t.TempDir()
	s := NewActivityStore(dir)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	snap, err := s.Snapshot()
	if err != nil || !snap.TrackingSince.IsZero() {
		t.Fatalf("empty snapshot: %+v %v", snap, err)
	}
	if err := s.Record(map[string]time.Time{"a": now.Add(-time.Minute)}, map[string]bool{"a": true, "b": true}, now); err != nil {
		t.Fatal(err)
	}
	// A newer handshake within the granularity does not rewrite the file.
	if err := s.Record(map[string]time.Time{"a": now}, nil, now); err != nil {
		t.Fatal(err)
	}
	fresh := NewActivityStore(dir) // read back from disk
	snap, err = fresh.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !snap.TrackingSince.Equal(now) || !snap.LastSeen["a"].Equal(now.Add(-time.Minute)) {
		t.Fatalf("snapshot: %+v", snap)
	}
	created := now.Add(-100 * 24 * time.Hour)
	if got := snap.IdleSince("b", created); !got.Equal(now) {
		t.Errorf("never-seen peer created before tracking: idle since %v, want tracking start", got)
	}
	if got := snap.IdleSince("b", now.Add(time.Hour)); !got.Equal(now.Add(time.Hour)) {
		t.Errorf("never-seen peer created after tracking: idle since %v", got)
	}
	// Deleted peers are forgotten.
	if err := fresh.Record(nil, map[string]bool{}, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if snap, _ := NewActivityStore(dir).Snapshot(); snap.Seen("a") {
		t.Error("deleted peer still in activity.yaml")
	}
}

// A network a peer routes inside the subnet is reserved as a whole.
func TestNextFreeIPSkipsRoutedNetworks(t *testing.T) {
	iface := &model.Interface{Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "site", AllowedIPs: "10.10.0.2/31"}, // covers .2 and .3
		{ID: "a", AllowedIPs: "10.10.0.4/32"},
	}}
	got, err := NextFreeIP(iface)
	if err != nil || got != "10.10.0.5/32" {
		t.Fatalf("NextFreeIP = %q, %v; want 10.10.0.5/32", got, err)
	}
	iface.Peers = append(iface.Peers, model.Peer{ID: "all", AllowedIPs: "10.10.0.0/24"})
	if got, err := NextFreeIP(iface); err == nil {
		t.Fatalf("subnet routed to a peer: got %q, want error", got)
	}
}
