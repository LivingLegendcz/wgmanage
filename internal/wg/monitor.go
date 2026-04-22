package wg

import (
	"context"
	"log/slog"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// StartMonitor polls WireGuard peer stats and enforces peer expiry.
func StartMonitor(ctx context.Context, mgr ManagerIface, peers *store.PeerStore, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runMonitorCycle(mgr, peers)
		}
	}
}

func runMonitorCycle(mgr ManagerIface, peers *store.PeerStore) {
	pf, err := peers.Load()
	if err != nil {
		slog.Error("monitor: load peers", "err", err)
		return
	}

	for ifaceName, iface := range pf.Interfaces {
		stats, err := mgr.Stats(ifaceName)
		if err != nil {
			slog.Warn("monitor: get stats", "iface", ifaceName, "err", err)
			continue
		}
		statsMap := make(map[string]PeerStats, len(stats))
		for _, s := range stats {
			statsMap[s.PublicKey] = s
		}

		now := time.Now()
		for _, peer := range iface.Peers {
			if !peer.Enabled {
				continue
			}
			// Check expiry
			if peer.ExpiresAt != nil && now.After(*peer.ExpiresAt) {
				slog.Info("monitor: peer expired, disabling", "peer", peer.Name, "id", peer.ID)
				if err := mgr.RemovePeer(ifaceName, peer.PublicKey); err != nil {
					slog.Error("monitor: remove expired peer", "peer", peer.Name, "err", err)
				}
				if err := peers.UpdatePeer(ifaceName, peer.ID, func(p *model.Peer) error {
					p.Enabled = false
					return nil
				}); err != nil {
					slog.Error("monitor: disable expired peer in store", "peer", peer.Name, "err", err)
				}
				continue
			}
			// Log stats
			if s, ok := statsMap[peer.PublicKey]; ok {
				online := now.Sub(s.LastHandshake) < 3*time.Minute
				slog.Debug("monitor: peer stats",
					"peer", peer.Name,
					"online", online,
					"last_handshake", s.LastHandshake,
					"rx_bytes", s.RxBytes,
					"tx_bytes", s.TxBytes,
				)
			}
		}
	}
}
