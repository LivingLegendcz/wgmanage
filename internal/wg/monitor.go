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

// Monitor polls WireGuard peer stats and enforces peer expiry.
type Monitor struct {
	Mgr    ManagerIface
	Peers  *store.PeerStore
	Tokens *store.TokenStore // optional: claim links of expired peers are revoked
	// statsDown remembers interfaces whose stats failed, so that a missing
	// interface is logged once instead of on every tick.
	statsDown map[string]bool
}

// StartMonitor runs the monitor until ctx is cancelled.
func StartMonitor(ctx context.Context, mgr ManagerIface, peers *store.PeerStore, tokens *store.TokenStore, interval time.Duration) {
	m := &Monitor{Mgr: mgr, Peers: peers, Tokens: tokens}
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
// an expired peer is never written to the peers file again) and logs stats.
func (m *Monitor) RunCycle(now time.Time) {
	if m.statsDown == nil {
		m.statsDown = map[string]bool{}
	}
	pf, err := m.Peers.Load()
	if err != nil {
		slog.Error("monitor: load peers", "err", err)
		return
	}

	for ifaceName, iface := range pf.Interfaces {
		for _, peer := range iface.Peers {
			if !peer.Enabled || !peer.Expired(now) {
				continue
			}
			slog.Info("monitor: peer expired, disabling", "peer", peer.Name, "id", peer.ID)
			if err := m.Peers.UpdatePeer(ifaceName, peer.ID, func(p *model.Peer) error {
				p.Enabled = false
				return nil
			}); err != nil {
				slog.Error("monitor: disable expired peer in store", "peer", peer.Name, "err", err)
			}
			if err := m.Mgr.RemovePeer(ifaceName, peer.PublicKey); err != nil {
				slog.Debug("monitor: remove expired peer from kernel", "peer", peer.Name, "err", err)
			}
			if m.Tokens != nil {
				if _, err := m.Tokens.RevokeForPeer(peer.ID); err != nil {
					slog.Error("monitor: revoke tokens of expired peer", "peer", peer.Name, "err", err)
				}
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
		if m.statsDown[ifaceName] {
			slog.Info("monitor: interface stats available again", "iface", ifaceName)
			delete(m.statsDown, ifaceName)
		}
		statsMap := make(map[string]PeerStats, len(stats))
		for _, s := range stats {
			statsMap[s.PublicKey] = s
		}
		for _, peer := range iface.Peers {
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
}
