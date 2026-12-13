package wg

import (
	"context"
	"log/slog"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// OnlineThreshold is how recent the last handshake must be for "online".
const OnlineThreshold = 3 * time.Minute

// Idle reports whether an active peer counts as idle: not seen for at least
// after (last handshake, or creation / start of tracking when never seen).
// after == 0 or activity not tracked yet → never idle.
func Idle(p model.Peer, act store.ActivityFile, after time.Duration, now time.Time) bool {
	if after <= 0 || act.TrackingSince.IsZero() || !p.Active(now) {
		return false
	}
	return now.Sub(act.IdleSince(p.ID, p.CreatedAt)) >= after
}

// Monitor polls WireGuard peer stats and enforces peer expiry.
type Monitor struct {
	Mgr    ManagerIface
	Peers  *store.PeerStore
	Tokens *store.TokenStore // optional: claim links of expired peers are revoked
	// Activity (optional) records last handshakes. With IdleAfter > 0 and
	// IdleDisable, peers idle for that long are disabled.
	Activity    *store.ActivityStore
	IdleAfter   time.Duration
	IdleDisable bool
	// OnAutoDisable (optional) is called after the monitor disabled a peer
	// (reason "expired" or "idle"), e.g. to write the audit log.
	OnAutoDisable func(iface string, p model.Peer, reason string)
	// IsManaged (optional) reports whether a key may be removed from the
	// kernel: a peer that declares the key of a hand-configured peer must not
	// remove that peer when it is disabled.
	IsManaged func(iface, pub string) bool
	// OnInterfaceUp (optional) is called when the stats of an interface are
	// read for the first time or again after a failure, e.g. to reconcile:
	// peers added while the interface was down reach the kernel, and its
	// hand-configured peers become known.
	OnInterfaceUp func(iface string)
	// seenUp remembers interfaces whose stats were read successfully.
	seenUp map[string]bool
	// statsDown remembers interfaces whose stats failed, so that a missing
	// interface is logged once instead of on every tick.
	statsDown map[string]bool
}

// StartMonitor runs the monitor until ctx is cancelled.
func StartMonitor(ctx context.Context, m *Monitor, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.RunCycle(time.Now())
		}
	}
}

// RunCycle disables expired peers (also when the interface is down, so that
// an expired peer is never written to the peers file again), records last
// handshakes, disables idle peers when configured and logs stats.
func (m *Monitor) RunCycle(now time.Time) {
	if m.statsDown == nil {
		m.statsDown = map[string]bool{}
	}
	pf, err := m.Peers.Load()
	if err != nil {
		slog.Error("monitor: load peers", "err", err)
		return
	}

	var act store.ActivityFile
	if m.Activity != nil {
		if act, err = m.Activity.Snapshot(); err != nil {
			slog.Error("monitor: load activity", "err", err)
		}
	}
	seen := map[string]time.Time{}
	known := map[string]bool{}

	for ifaceName, iface := range pf.Interfaces {
		for _, peer := range iface.Peers {
			known[peer.ID] = true
			if peer.Enabled && peer.Expired(now) {
				slog.Info("monitor: peer expired, disabling", "peer", peer.Name, "id", peer.ID)
				m.disable(ifaceName, peer, "expired")
			}
		}

		stats, err := m.Mgr.Stats(ifaceName)
		if err != nil {
			if !m.statsDown[ifaceName] {
				slog.Warn("monitor: interface stats unavailable (further errors are suppressed until it recovers)", "iface", ifaceName, "err", err)
				m.statsDown[ifaceName] = true
			}
			continue
		}
		wasDown := m.statsDown[ifaceName]
		if wasDown {
			slog.Info("monitor: interface stats available again", "iface", ifaceName)
			delete(m.statsDown, ifaceName)
		}
		if m.seenUp == nil {
			m.seenUp = map[string]bool{}
		}
		if (wasDown || !m.seenUp[ifaceName]) && m.OnInterfaceUp != nil {
			m.OnInterfaceUp(ifaceName)
		}
		m.seenUp[ifaceName] = true
		statsMap := make(map[string]PeerStats, len(stats))
		for _, s := range stats {
			statsMap[s.PublicKey] = s
		}
		for _, peer := range iface.Peers {
			if s, ok := statsMap[peer.PublicKey]; ok && !s.LastHandshake.IsZero() {
				seen[peer.ID] = s.LastHandshake
				if act.LastSeen != nil && s.LastHandshake.After(act.LastSeen[peer.ID]) {
					act.LastSeen[peer.ID] = s.LastHandshake // a handshake right now counts
				}
			}
			// Only with live stats: while the interface is down nobody can
			// connect, which says nothing about the peer.
			if m.IdleDisable && Idle(peer, act, m.IdleAfter, now) {
				slog.Info("monitor: peer idle, disabling", "peer", peer.Name, "id", peer.ID,
					"idle_since", act.IdleSince(peer.ID, peer.CreatedAt))
				m.disable(ifaceName, peer, "idle")
				continue
			}
			if s, ok := statsMap[peer.PublicKey]; ok && peer.Active(now) {
				slog.Debug("monitor: peer stats",
					"peer", peer.Name,
					"online", now.Sub(s.LastHandshake) < OnlineThreshold,
					"last_handshake", s.LastHandshake,
					"rx_bytes", s.RxBytes,
					"tx_bytes", s.TxBytes,
				)
			}
		}
	}

	if m.Activity != nil {
		if err := m.Activity.Record(seen, known, now); err != nil {
			slog.Error("monitor: record activity", "err", err)
		}
	}
}

// disable turns a peer off after expiry or idleness: store, kernel, claim links.
func (m *Monitor) disable(ifaceName string, peer model.Peer, reason string) {
	if err := m.Peers.UpdatePeer(ifaceName, peer.ID, func(p *model.Peer) error {
		p.Enabled = false
		return nil
	}); err != nil {
		slog.Error("monitor: disable peer in store", "peer", peer.Name, "reason", reason, "err", err)
		return
	}
	if m.IsManaged == nil || m.IsManaged(ifaceName, peer.PublicKey) {
		if err := m.Mgr.RemovePeer(ifaceName, peer.PublicKey); err != nil {
			slog.Debug("monitor: remove disabled peer from kernel", "peer", peer.Name, "err", err)
		}
	}
	if m.Tokens != nil {
		if _, err := m.Tokens.RevokeForPeer(peer.ID); err != nil {
			slog.Error("monitor: revoke tokens of disabled peer", "peer", peer.Name, "err", err)
		}
	}
	if m.OnAutoDisable != nil {
		m.OnAutoDisable(ifaceName, peer, reason)
	}
}
