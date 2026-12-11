package wg

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// Reconciler syncs the declared state in peers.yaml with the running WireGuard
// kernel state and the server config file in wgCfgDir.
type Reconciler struct {
	mu       sync.Mutex
	mgr      ManagerIface
	peers    *store.PeerStore
	secrets  *store.SecretStore
	wgCfgDir string
	// NATInterface is used for MASQUERADE rules in a newly generated server
	// config (see SyncServerConf). Empty = no NAT rules.
	NATInterface string
}

func NewReconciler(mgr ManagerIface, peers *store.PeerStore, secrets *store.SecretStore, wgCfgDir string) *Reconciler {
	return &Reconciler{mgr: mgr, peers: peers, secrets: secrets, wgCfgDir: wgCfgDir}
}

// Reconcile reads peers.yaml and ensures the kernel WireGuard state and the
// server config files match. All interfaces are processed; the returned error
// joins every failure.
func (r *Reconciler) Reconcile() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	pf, err := r.peers.Load()
	if err != nil {
		return fmt.Errorf("load peers: %w", err)
	}

	var errs []error
	for ifaceName, iface := range pf.Interfaces {
		if err := r.reconcileInterface(ifaceName, iface); err != nil && !errors.Is(err, ErrUnavailable) {
			errs = append(errs, fmt.Errorf("reconcile %s: %w", ifaceName, err))
		}
		if err := SyncServerConf(r.wgCfgDir, ifaceName, iface, r.secrets, r.NATInterface); err != nil {
			errs = append(errs, fmt.Errorf("sync server conf %s: %w", ifaceName, err))
		}
	}
	return errors.Join(errs...)
}

// ConfigDir returns the WireGuard config directory (e.g. /etc/wireguard).
func (r *Reconciler) ConfigDir() string { return r.wgCfgDir }

// Stats returns live peer statistics for an interface.
func (r *Reconciler) Stats(ifaceName string) ([]PeerStats, error) { return r.mgr.Stats(ifaceName) }

// SyncConf rewrites the server config file of one interface from peers.yaml.
func (r *Reconciler) SyncConf(ifaceName string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	pf, err := r.peers.Load()
	if err != nil {
		return err
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		return fmt.Errorf("interface %s not found", ifaceName)
	}
	return SyncServerConf(r.wgCfgDir, ifaceName, iface, r.secrets, r.NATInterface)
}

func (r *Reconciler) reconcileInterface(ifaceName string, iface *model.Interface) error {
	stats, err := r.mgr.Stats(ifaceName)
	if err != nil {
		return fmt.Errorf("get kernel state: %w", err)
	}

	kernelPeers := make(map[string]bool, len(stats))
	for _, s := range stats {
		kernelPeers[s.PublicKey] = true
	}

	var errs []error
	for _, peer := range iface.Peers {
		if !peer.Enabled {
			if kernelPeers[peer.PublicKey] {
				slog.Info("reconcile: removing disabled peer", "peer", peer.Name, "iface", ifaceName)
				if err := r.mgr.RemovePeer(ifaceName, peer.PublicKey); err != nil {
					errs = append(errs, fmt.Errorf("remove peer %s: %w", peer.Name, err))
				}
			}
			continue
		}
		if !kernelPeers[peer.PublicKey] {
			slog.Info("reconcile: adding missing peer", "peer", peer.Name, "iface", ifaceName)
			pc := PeerConfig{PublicKey: peer.PublicKey, AllowedIP: peer.AllowedIPs}
			// Peers imported without a private key may still have a PSK stored;
			// a missing secret must not keep the peer out of the kernel.
			if sec, err := r.secrets.Get(peer.ID); err == nil {
				pc.PresharedKey = sec.PresharedKey
			}
			if err := r.mgr.AddPeer(ifaceName, pc); err != nil {
				errs = append(errs, fmt.Errorf("add peer %s: %w", peer.Name, err))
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
			slog.Info("reconcile: removing undeclared peer", "pubkey", shortKey(s.PublicKey), "iface", ifaceName)
			if err := r.mgr.RemovePeer(ifaceName, s.PublicKey); err != nil {
				errs = append(errs, fmt.Errorf("remove undeclared peer: %w", err))
			}
		}
	}
	return errors.Join(errs...)
}

func shortKey(k string) string {
	if len(k) > 8 {
		return k[:8]
	}
	return k
}
