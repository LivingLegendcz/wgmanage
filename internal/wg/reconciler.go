package wg

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// Reconciler syncs the declared state in peers.yaml with the running WireGuard
// kernel state and the peer-only file <data_dir>/<iface>.peers (loaded by
// wg-quick via `wg addconf`).
type Reconciler struct {
	mu       sync.Mutex
	mgr      ManagerIface
	peers    *store.PeerStore
	secrets  *store.SecretStore
	wgCfgDir string
	dataDir  string
	// managed holds, per interface, the public keys wgmanage has declared.
	// Only those are removed from the kernel when they disappear from
	// peers.yaml; peers configured by hand (site-to-site peers in the
	// root-owned wg0.conf) are left alone.
	managed map[string]map[string]bool
	// savedManaged holds, per interface, the content last written to the
	// managed-keys file (see ManagedKeysPath), to skip identical writes.
	savedManaged map[string]string
	// foreign holds, per interface, the kernel peers wgmanage does not
	// manage (as seen at the last reconcile). Managed peers that overlap
	// their AllowedIPs are never configured, so a hand-written site-to-site
	// peer cannot lose its routes.
	foreign map[string][]model.Peer
	now     func() time.Time
}

// NewReconciler creates a reconciler. The peers file is written next to
// peers.yaml (the data directory); wgCfgDir is only read (e.g. to refuse
// creating an interface whose wg-quick config already exists).
func NewReconciler(mgr ManagerIface, peers *store.PeerStore, secrets *store.SecretStore, wgCfgDir string) *Reconciler {
	return &Reconciler{
		mgr: mgr, peers: peers, secrets: secrets, wgCfgDir: wgCfgDir,
		dataDir:      filepath.Dir(peers.Path()),
		managed:      map[string]map[string]bool{},
		savedManaged: map[string]string{},
		foreign:      map[string][]model.Peer{},
		now:          time.Now,
	}
}

// Reconcile reads peers.yaml and ensures the kernel WireGuard state and the
// peers files match. All interfaces are processed; the returned error joins
// every failure.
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
		if err := SyncPeersFile(r.dataDir, ifaceName, iface, r.secrets, r.foreign[ifaceName]...); err != nil {
			errs = append(errs, fmt.Errorf("sync peers file %s: %w", ifaceName, err))
		}
	}
	return errors.Join(errs...)
}

// ConfigDir returns the WireGuard config directory (e.g. /etc/wireguard).
func (r *Reconciler) ConfigDir() string { return r.wgCfgDir }

// DataDir returns the directory the peers files are written to.
func (r *Reconciler) DataDir() string { return r.dataDir }

// Stats returns live peer statistics for an interface.
func (r *Reconciler) Stats(ifaceName string) ([]PeerStats, error) { return r.mgr.Stats(ifaceName) }

// SyncConf rewrites the peers file of one interface from peers.yaml.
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
	r.rememberManaged(ifaceName, iface)
	return SyncPeersFile(r.dataDir, ifaceName, iface, r.secrets, r.foreign[ifaceName]...)
}

// IPConflicts returns the peers of iface that are not configured because
// their AllowedIPs overlap another peer (see model.Interface.IPConflicts).
func (r *Reconciler) IPConflicts(ifaceName string, iface *model.Interface) map[string]model.IPConflict {
	r.mu.Lock()
	foreign := r.foreign[ifaceName]
	r.mu.Unlock()
	return iface.IPConflicts(r.now(), foreign...)
}

// rememberManaged records the declared keys of iface. On first use the keys
// from the existing peers file and from the managed-keys file are included
// too: a peer deleted from peers.yaml while the service was down, or whose
// removal from the kernel failed before a restart, is still known as managed
// and is removed by the next reconcile.
func (r *Reconciler) rememberManaged(ifaceName string, iface *model.Interface) map[string]bool {
	m, ok := r.managed[ifaceName]
	if !ok {
		m = ReadPeersFileKeys(PeersFilePath(r.dataDir, ifaceName))
		for k := range ReadPeersFileKeys(ManagedKeysPath(r.dataDir, ifaceName)) {
			m[k] = true
		}
		r.managed[ifaceName] = m
	}
	for _, p := range iface.Peers {
		m[p.PublicKey] = true
	}
	r.saveManaged(ifaceName, m)
	return m
}

// saveManaged persists the managed keys of an interface, so that a key that
// disappears from the peers file before it is removed from the kernel is not
// forgotten across a restart. Errors are logged: the in-memory set still
// works until the next restart.
func (r *Reconciler) saveManaged(ifaceName string, m map[string]bool) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("# Public keys wgmanage manages on this interface (generated, do not edit).\n")
	for _, k := range keys {
		b.WriteString("PublicKey = " + k + "\n")
	}
	data := b.String()
	if r.savedManaged[ifaceName] == data {
		return
	}
	if err := WriteManagedKeys(r.dataDir, ifaceName, []byte(data)); err != nil {
		slog.Error("save managed keys", "iface", ifaceName, "err", err)
		return
	}
	r.savedManaged[ifaceName] = data
}

func normalizePrefixes(list []string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p.Masked().String())
		}
	}
	slices.Sort(out)
	return out
}

// drift reports why the kernel peer differs from the declared config ("" = in sync).
func drift(k PeerStats, pc PeerConfig) string {
	if !slices.Equal(normalizePrefixes(k.AllowedIPs), normalizePrefixes(strings.Split(pc.AllowedIP, ","))) {
		return "allowed_ips"
	}
	if k.PresharedKey != pc.PresharedKey {
		return "preshared_key"
	}
	if k.Keepalive != time.Duration(pc.Keepalive)*time.Second {
		return "keepalive"
	}
	// Road-warrior endpoints roam; only declared endpoints are enforced.
	if pc.Endpoint != "" && k.Endpoint != pc.Endpoint {
		return "endpoint"
	}
	return ""
}

func (r *Reconciler) reconcileInterface(ifaceName string, iface *model.Interface) error {
	managed := r.rememberManaged(ifaceName, iface)
	stats, err := r.mgr.Stats(ifaceName)
	if err != nil {
		return fmt.Errorf("get kernel state: %w", err)
	}

	kernel := make(map[string]PeerStats, len(stats))
	var foreign []model.Peer
	for _, s := range stats {
		kernel[s.PublicKey] = s
		if !managed[s.PublicKey] {
			foreign = append(foreign, model.Peer{Name: "unmanaged " + shortKey(s.PublicKey), PublicKey: s.PublicKey,
				AllowedIPs: strings.Join(s.AllowedIPs, ","), Enabled: true})
		}
	}
	r.foreign[ifaceName] = foreign

	now := r.now()
	conflicts := iface.IPConflicts(now, foreign...)
	active := make(map[string]bool, len(iface.Peers))
	var errs []error
	for i := range iface.Peers {
		peer := &iface.Peers[i]
		if !peer.Active(now) {
			continue
		}
		if c, ok := conflicts[peer.ID]; ok {
			// Not marked active: if it is in the kernel already, it is removed below.
			errs = append(errs, fmt.Errorf("peer %s not configured: %w", peer.Name, c))
			continue
		}
		active[peer.PublicKey] = true
		sec, err := peerSecret(r.secrets, peer.ID)
		if err != nil {
			// Never push the peer without its PSK because secrets are unreadable.
			errs = append(errs, fmt.Errorf("peer %s: %w", peer.Name, err))
			continue
		}
		pc := PeerConfigFor(peer, sec)
		k, inKernel := kernel[peer.PublicKey]
		switch {
		case !inKernel:
			slog.Info("reconcile: adding missing peer", "peer", peer.Name, "iface", ifaceName)
		case drift(k, pc) != "":
			slog.Info("reconcile: updating peer", "peer", peer.Name, "iface", ifaceName, "field", drift(k, pc))
		default:
			continue
		}
		if err := r.mgr.AddPeer(ifaceName, pc); err != nil {
			errs = append(errs, fmt.Errorf("configure peer %s: %w", peer.Name, err))
		}
	}

	// Remove disabled, expired and deleted peers — but only peers wgmanage
	// manages; hand-configured peers from the root-owned wg0.conf stay.
	for _, s := range stats {
		if active[s.PublicKey] || !managed[s.PublicKey] {
			continue
		}
		slog.Info("reconcile: removing inactive or undeclared peer", "pubkey", shortKey(s.PublicKey), "iface", ifaceName)
		if err := r.mgr.RemovePeer(ifaceName, s.PublicKey); err != nil {
			errs = append(errs, fmt.Errorf("remove peer %s: %w", shortKey(s.PublicKey), err))
		}
	}

	// Forget keys that are neither declared nor in the kernel any more.
	declared := make(map[string]bool, len(iface.Peers))
	for _, p := range iface.Peers {
		declared[p.PublicKey] = true
	}
	for k := range managed {
		if _, inKernel := kernel[k]; !declared[k] && !inKernel {
			delete(managed, k)
		}
	}
	r.saveManaged(ifaceName, managed)
	return errors.Join(errs...)
}

func shortKey(k string) string {
	if len(k) > 8 {
		return k[:8]
	}
	return k
}
