package model

import (
	"testing"
	"time"
)

func TestIPConflicts(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	iface := &Interface{Peers: []Peer{
		{ID: "a", Name: "alice", AllowedIPs: "10.10.0.2/32", Enabled: true},
		{ID: "site", Name: "site", AllowedIPs: "10.10.0.3/32, 192.168.1.0/24", Enabled: true},
		{ID: "dup", Name: "dup", AllowedIPs: "10.10.0.2/32", Enabled: true},                  // same address as alice
		{ID: "lan", Name: "lan", AllowedIPs: "10.10.0.9/32, 192.168.1.50/32", Enabled: true}, // inside site's LAN
		{ID: "off", Name: "off", AllowedIPs: "10.10.0.2/32", Enabled: false},                 // disabled: ignored
		{ID: "exp", Name: "exp", AllowedIPs: "10.10.0.3/32", Enabled: true, ExpiresAt: &past},
		{ID: "ok", Name: "ok", AllowedIPs: "10.10.0.4/32", Enabled: true},
	}}
	c := iface.IPConflicts(now)
	if len(c) != 2 || c["dup"].OtherID != "a" || c["lan"].OtherID != "site" {
		t.Fatalf("conflicts: %+v", c)
	}
	if c["lan"].Prefix.String() != "192.168.1.50/32" || c["lan"].OtherPrefix.String() != "192.168.1.0/24" {
		t.Errorf("lan conflict: %+v", c["lan"])
	}

	// A foreign (hand-configured) peer wins over every managed peer.
	c = iface.IPConflicts(now, Peer{Name: "manual", AllowedIPs: "10.10.0.4/32", Enabled: true})
	if _, ok := c["ok"]; !ok {
		t.Errorf("overlap with foreign peer not reported: %+v", c)
	}

	// Enabling "off" would take alice's address.
	if got := iface.ConflictFor(iface.Peers[4], now); got == nil || got.OtherID != "a" {
		t.Errorf("ConflictFor(off) = %+v", got)
	}
	if got := iface.ConflictFor(Peer{ID: "new", AllowedIPs: "10.10.0.5/32"}, now); got != nil {
		t.Errorf("free address reported as conflict: %v", got)
	}
}
