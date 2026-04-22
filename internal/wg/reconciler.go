package wg

import (
	"fmt"
	"log/slog"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// Reconciler syncs the declared state in peers.yaml with the running WireGuard kernel state.
type Reconciler struct {
	mgr     ManagerIface
	peers   *store.PeerStore
	secrets *store.SecretStore
	wgCfgDir string
}

func NewReconciler(mgr ManagerIface, peers *store.PeerStore, secrets *store.SecretStore, wgCfgDir string) *Reconciler {
	return &Reconciler{mgr: mgr, peers: peers, secrets: secrets, wgCfgDir: wgCfgDir}
}

// Reconcile reads peers.yaml and ensures the kernel WireGuard state matches.
func (r *Reconciler) Reconcile() error {
	pf, err := r.peers.Load()
	if err != nil {
		return fmt.Errorf("load peers: %w", err)
	}

	for ifaceName, iface := range pf.Interfaces {
		if err := r.reconcileInterface(ifaceName, iface); err != nil {
			slog.Error("reconcile interface", "iface", ifaceName, "err", err)
		}
		if err := SyncServerConf(r.wgCfgDir, ifaceName, iface, r.secrets); err != nil {
			slog.Warn("sync server conf", "iface", ifaceName, "err", err)
		}
	}
	return nil
}

func (r *Reconciler) reconcileInterface(ifaceName string, iface *model.Interface) error {
	stats, err := r.mgr.Stats(ifaceName)
	if err != nil {
		return fmt.Errorf("get kernel state for %s: %w", ifaceName, err)
	}

	kernelPeers := make(map[string]bool, len(stats))
	for _, s := range stats {
		kernelPeers[s.PublicKey] = true
	}

	// Add/update peers that should be enabled
	for _, peer := range iface.Peers {
		if !peer.Enabled {
			if kernelPeers[peer.PublicKey] {
				slog.Info("reconcile: removing disabled peer", "peer", peer.Name, "iface", ifaceName)
				if err := r.mgr.RemovePeer(ifaceName, peer.PublicKey); err != nil {
					slog.Error("reconcile: remove peer", "peer", peer.Name, "err", err)
				}
			}
			continue
		}
		if !kernelPeers[peer.PublicKey] {
			slog.Info("reconcile: adding missing peer", "peer", peer.Name, "iface", ifaceName)
			sec, err := r.secrets.Get(peer.ID)
			if err != nil {
				slog.Error("reconcile: get secret", "peer", peer.Name, "err", err)
				continue
			}
			if err := r.mgr.AddPeer(ifaceName, PeerConfig{
				PublicKey:    peer.PublicKey,
				PresharedKey: sec.PresharedKey,
				AllowedIP:    peer.AllowedIPs,
			}); err != nil {
				slog.Error("reconcile: add peer", "peer", peer.Name, "err", err)
			}
		}
	}

	// Remove peers from kernel that are no longer declared
	declaredKeys := make(map[string]bool, len(iface.Peers))
	for _, p := range iface.Peers {
		if p.Enabled {
			declaredKeys[p.PublicKey] = true
		}
	}
	for _, s := range stats {
		if !declaredKeys[s.PublicKey] {
			slog.Info("reconcile: removing undeclared peer", "pubkey", s.PublicKey[:8], "iface", ifaceName)
			if err := r.mgr.RemovePeer(ifaceName, s.PublicKey); err != nil {
				slog.Error("reconcile: remove undeclared peer", "err", err)
			}
		}
	}
	return nil
}
