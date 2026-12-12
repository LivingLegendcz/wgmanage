package wg

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// A peer whose AllowedIPs overlap an earlier peer or a hand-configured
// kernel peer is neither pushed to the kernel nor written to the peers file.
func TestReconcileSkipsOverlappingPeers(t *testing.T) {
	dir := t.TempDir()
	secrets, _ := store.NewSecretStore(dir, testMaster)
	peers := store.NewPeerStore(dir)
	alice, dup, lan, manual := mustKP(t), mustKP(t), mustKP(t), mustKP(t)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "a", Name: "alice", PublicKey: alice.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true},
		{ID: "d", Name: "dup", PublicKey: dup.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true},
		{ID: "l", Name: "lan", PublicKey: lan.PublicKey, AllowedIPs: "10.10.0.4/32, 10.20.0.7/32", Enabled: true},
	}})
	k := &fakeKernel{peers: map[string]PeerStats{
		manual.PublicKey: {PublicKey: manual.PublicKey, AllowedIPs: []string{"10.20.0.0/24"}},
	}}
	r := NewReconciler(k, peers, secrets, dir)
	err := r.Reconcile()
	if err == nil || !strings.Contains(err.Error(), "dup") || !strings.Contains(err.Error(), "lan") {
		t.Fatalf("want conflict errors for dup and lan, got %v", err)
	}
	if _, ok := k.peers[alice.PublicKey]; !ok {
		t.Error("alice not configured")
	}
	for name, kp := range map[string]KeyPair{"dup": dup, "lan": lan} {
		if _, ok := k.peers[kp.PublicKey]; ok {
			t.Errorf("%s configured despite overlap", name)
		}
	}
	if got := k.peers[manual.PublicKey].AllowedIPs; len(got) != 1 || got[0] != "10.20.0.0/24" {
		t.Errorf("hand-configured peer changed: %v", got)
	}
	data, _ := os.ReadFile(PeersFilePath(dir, "wg0"))
	if strings.Contains(string(data), dup.PublicKey) || strings.Contains(string(data), lan.PublicKey) {
		t.Errorf("overlapping peer written to peers file:\n%s", data)
	}
	pf, _ := peers.Load()
	if c := r.IPConflicts("wg0", pf.Interfaces["wg0"]); len(c) != 2 {
		t.Errorf("IPConflicts = %+v", c)
	}

	// Fixing the address in peers.yaml brings the peer in.
	peers.UpdatePeer("wg0", "d", func(p *model.Peer) error { p.AllowedIPs = "10.10.0.3/32"; return nil })
	r.Reconcile()
	if _, ok := k.peers[dup.PublicKey]; !ok {
		t.Error("fixed peer not configured")
	}
}

func TestMonitorIdlePeers(t *testing.T) {
	dir := t.TempDir()
	peers := store.NewPeerStore(dir)
	tokens := store.NewTokenStore(dir)
	act := store.NewActivityStore(dir)
	busy, idle, fresh := mustKP(t), mustKP(t), mustKP(t)
	now := time.Now()
	old := now.Add(-90 * 24 * time.Hour)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", Peers: []model.Peer{
		{ID: "b", Name: "busy", PublicKey: busy.PublicKey, AllowedIPs: "10.10.0.2/32", Enabled: true, CreatedAt: old},
		{ID: "i", Name: "idle", PublicKey: idle.PublicKey, AllowedIPs: "10.10.0.3/32", Enabled: true, CreatedAt: old},
		{ID: "f", Name: "fresh", PublicKey: fresh.PublicKey, AllowedIPs: "10.10.0.4/32", Enabled: true, CreatedAt: now},
	}})
	k := &fakeKernel{peers: map[string]PeerStats{
		busy.PublicKey: {PublicKey: busy.PublicKey, LastHandshake: now.Add(-time.Minute)},
		idle.PublicKey: {PublicKey: idle.PublicKey},
	}}
	var disabled []string
	m := &Monitor{Mgr: k, Peers: peers, Tokens: tokens, Activity: act,
		IdleAfter: 60 * 24 * time.Hour, IdleDisable: true,
		OnAutoDisable: func(_ string, p model.Peer, reason string) { disabled = append(disabled, p.Name+":"+reason) }}

	// First cycle after an upgrade: tracking starts now, nobody is idle yet.
	m.RunCycle(now)
	if len(disabled) != 0 {
		t.Fatalf("disabled right after tracking started: %v", disabled)
	}
	snap, _ := act.Snapshot()
	if !snap.Seen("b") || snap.Seen("i") {
		t.Fatalf("activity: %+v", snap)
	}

	// 61 days later: "idle" never connected since tracking started → disabled.
	// "busy" handshakes now, "fresh" was created at the start → stays.
	later := now.Add(61 * 24 * time.Hour)
	k.peers[busy.PublicKey] = PeerStats{PublicKey: busy.PublicKey, LastHandshake: later.Add(-time.Minute)}
	m.RunCycle(later)
	if len(disabled) != 2 || !contains(disabled, "idle:idle") || !contains(disabled, "fresh:idle") {
		t.Fatalf("disabled = %v", disabled)
	}
	pf, _ := peers.Load()
	for _, p := range pf.Interfaces["wg0"].Peers {
		if p.Name == "busy" && !p.Enabled {
			t.Error("busy peer disabled")
		}
		if p.Name == "idle" && p.Enabled {
			t.Error("idle peer still enabled")
		}
	}
	if _, ok := k.peers[idle.PublicKey]; ok {
		t.Error("idle peer still in kernel")
	}
}

// With idle_action = "mark" nothing is disabled; Idle reports the peer.
func TestIdleMarkOnly(t *testing.T) {
	now := time.Now()
	act := store.ActivityFile{TrackingSince: now.Add(-100 * 24 * time.Hour), LastSeen: map[string]time.Time{"a": now.Add(-70 * 24 * time.Hour)}}
	p := model.Peer{ID: "a", Enabled: true, CreatedAt: now.Add(-200 * 24 * time.Hour)}
	if !Idle(p, act, 60*24*time.Hour, now) {
		t.Error("peer not seen for 70 days not idle")
	}
	if Idle(p, act, 0, now) {
		t.Error("idle detection off but peer idle")
	}
	p.Enabled = false
	if Idle(p, act, 60*24*time.Hour, now) {
		t.Error("disabled peer reported idle")
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
