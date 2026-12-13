package wg

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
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
	// foreignKnown marks interfaces whose foreign peers are known: seen in
	// the kernel by this process, or loaded from the foreign-keys file that
	// every successful kernel read writes (see ForeignKeysPath).
	foreignKnown map[string]bool
	// savedForeign holds, per interface, the content last written to the
	// foreign-keys file, to skip identical writes.
	savedForeign map[string]string
	now          func() time.Time
}

// ErrHandConfiguredKey refuses a public key that belongs to a peer configured
// by hand in the kernel (e.g. a site-to-site [Peer] of wg0.conf).
var ErrHandConfiguredKey = errors.New("public key belongs to a hand-configured peer on this interface (wg0.conf); wgmanage does not take it over")

// ErrKernelStateUnknown refuses a client-supplied public key while the
// interface is down and its hand-configured peers have never been seen.
var ErrKernelStateUnknown = errors.New("the WireGuard interface is not running and its hand-configured peers are not known yet; try again when it is up")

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
		foreignKnown: map[string]bool{},
		savedForeign: map[string]string{},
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
		if err := r.syncPeersFile(ifaceName, iface); err != nil {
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
	if stats, err := r.mgr.Stats(ifaceName); err == nil {
		managed := r.rememberManaged(ifaceName, iface, r.unmanagedKeys(ifaceName, stats), true)
		r.observeForeign(ifaceName, stats, managed)
	} else {
		// No new key is taken over until the kernel can be read: the saved
		// foreign keys may be stale (a hand-configured peer added to
		// wg0.conf while the interface was down is not in them). The new
		// peer stays out of the peers file and is configured by the first
		// reconcile that reads the kernel (the monitor reconciles when the
		// interface comes up).
		r.rememberManaged(ifaceName, iface, nil, false)
	}
	return r.syncPeersFile(ifaceName, iface)
}

// syncPeersFile writes the peers file of an interface with the peers whose
// key is managed. A declared key that is not managed (it belongs to a
// hand-configured peer, or the kernel could not be checked yet) never goes
// into the file that wg-quick loads at boot.
func (r *Reconciler) syncPeersFile(ifaceName string, iface *model.Interface) error {
	m := r.loadManaged(ifaceName)
	cp := *iface
	cp.Peers = make([]model.Peer, 0, len(iface.Peers))
	for _, p := range iface.Peers {
		if m[p.PublicKey] {
			cp.Peers = append(cp.Peers, p)
		}
	}
	return SyncPeersFile(r.dataDir, ifaceName, &cp, r.secrets, r.foreign[ifaceName]...)
}

// CheckClientKey refuses a client-supplied public key (claim link, bring your
// own key) that belongs to a peer in the kernel that wgmanage does not manage
// (a hand-configured peer, e.g. a site-to-site [Peer] of the root-owned
// wg0.conf): configuring it would rewrite that peer and later remove it.
// When the kernel cannot be read, the foreign peers seen last (in this
// process or saved in the foreign-keys file) are used; when none were ever
// seen, the key is refused with ErrKernelStateUnknown. The saved keys may be
// stale, so an accepted key is still taken over only by a reconcile that
// reads the kernel (see rememberManaged).
func (r *Reconciler) CheckClientKey(ifaceName, pub string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var keys map[string]bool
	if stats, err := r.mgr.Stats(ifaceName); err == nil {
		keys = r.unmanagedKeys(ifaceName, stats)
	} else {
		var known bool
		if keys, known = r.knownForeign(ifaceName); !known {
			return ErrKernelStateUnknown
		}
	}
	if keys[pub] {
		return ErrHandConfiguredKey
	}
	return nil
}

// IsManaged reports whether wgmanage manages pub on an interface. Code that
// removes a key from the kernel directly checks it first, so that a peer
// declaring the key of a hand-configured peer never removes that peer.
func (r *Reconciler) IsManaged(ifaceName, pub string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.loadManaged(ifaceName)[pub]
}

// observeForeign records the foreign peers of a successful kernel read and
// saves their keys, so that they are known after a restart while the
// interface is down.
func (r *Reconciler) observeForeign(ifaceName string, stats []PeerStats, managed map[string]bool) {
	foreign := foreignPeers(stats, managed)
	r.foreign[ifaceName] = foreign
	r.foreignKnown[ifaceName] = true
	keys := make(map[string]bool, len(foreign))
	for _, p := range foreign {
		keys[p.PublicKey] = true
	}
	data := keysContent(foreignKeysHeader, keys)
	if r.savedForeign[ifaceName] == data {
		return
	}
	if err := WriteForeignKeys(r.dataDir, ifaceName, []byte(data)); err != nil {
		slog.Error("save foreign keys", "iface", ifaceName, "err", err)
		return
	}
	r.savedForeign[ifaceName] = data
}

// knownForeign returns the keys of the foreign peers seen last and whether
// they are known at all: from this process, or from the foreign-keys file.
func (r *Reconciler) knownForeign(ifaceName string) (map[string]bool, bool) {
	if !r.foreignKnown[ifaceName] {
		path := ForeignKeysPath(r.dataDir, ifaceName)
		if _, err := os.Stat(path); err != nil {
			return map[string]bool{}, false
		}
		var foreign []model.Peer
		for k := range ReadPeersFileKeys(path) {
			foreign = append(foreign, model.Peer{Name: "unmanaged " + shortKey(k), PublicKey: k, Enabled: true})
		}
		r.foreign[ifaceName] = foreign
		r.foreignKnown[ifaceName] = true
	}
	return r.foreignKeys(ifaceName), true
}

// loadManaged returns the managed keys of an interface. On first use the keys
// from the existing peers file are loaded, and the managed-keys file is merged
// on every call: a peer deleted from peers.yaml while the service was down, or
// whose removal from the kernel failed before a restart, is still known as
// managed and is removed by the next reconcile, and keys that `wgmanage
// import` took over while the service runs are picked up.
func (r *Reconciler) loadManaged(ifaceName string) map[string]bool {
	m, ok := r.managed[ifaceName]
	if !ok {
		m = ReadPeersFileKeys(PeersFilePath(r.dataDir, ifaceName))
		r.managed[ifaceName] = m
	}
	for k := range ReadPeersFileKeys(ManagedKeysPath(r.dataDir, ifaceName)) {
		m[k] = true
	}
	return m
}

// unmanagedKeys returns the keys of the kernel peers that are not managed.
func (r *Reconciler) unmanagedKeys(ifaceName string, stats []PeerStats) map[string]bool {
	m := r.loadManaged(ifaceName)
	out := map[string]bool{}
	for _, s := range stats {
		if !m[s.PublicKey] {
			out[s.PublicKey] = true
		}
	}
	return out
}

// foreignKeys returns the keys of the foreign peers seen at the last reconcile.
func (r *Reconciler) foreignKeys(ifaceName string) map[string]bool {
	out := map[string]bool{}
	for _, p := range r.foreign[ifaceName] {
		out[p.PublicKey] = true
	}
	return out
}

func foreignPeers(stats []PeerStats, managed map[string]bool) []model.Peer {
	var foreign []model.Peer
	for _, s := range stats {
		if !managed[s.PublicKey] {
			foreign = append(foreign, model.Peer{Name: "unmanaged " + shortKey(s.PublicKey), PublicKey: s.PublicKey,
				AllowedIPs: strings.Join(s.AllowedIPs, ","), Enabled: true})
		}
	}
	return foreign
}

// IPConflicts returns the peers of iface that are not configured because
// their AllowedIPs overlap another peer (see model.Interface.IPConflicts).
func (r *Reconciler) IPConflicts(ifaceName string, iface *model.Interface) map[string]model.IPConflict {
	r.mu.Lock()
	foreign := r.foreign[ifaceName]
	r.mu.Unlock()
	return iface.IPConflicts(r.now(), foreign...)
}

// rememberManaged records the declared keys of iface as managed, except keys
// in unmanaged (and no new key at all when adoptNew is false: the kernel
// could not be read): those belong to peers in the kernel that wgmanage does not
// manage (hand-configured peers), and declaring their key in peers.yaml must
// not hand them over to wgmanage. Such a declared peer is reported as a
// conflict and never configured (see model.Interface.IPConflicts). Callers
// that add a peer to the kernel record it first (SyncConf), so a new key is
// never in the kernel before it is managed.
func (r *Reconciler) rememberManaged(ifaceName string, iface *model.Interface, unmanaged map[string]bool, adoptNew bool) map[string]bool {
	m := r.loadManaged(ifaceName)
	for _, p := range iface.Peers {
		if m[p.PublicKey] || !adoptNew {
			continue
		}
		if unmanaged[p.PublicKey] {
			slog.Warn("declared peer uses the key of a hand-configured peer, not managed", "peer", p.Name, "iface", ifaceName, "pubkey", shortKey(p.PublicKey))
			continue
		}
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
	lock, err := lockManagedKeys(r.dataDir, ifaceName)
	if err != nil {
		slog.Error("save managed keys", "iface", ifaceName, "err", err)
		return
	}
	defer lock.Unlock()
	// Keep keys another process (wgmanage import) added since the last write.
	written := parseKeys([]byte(r.savedManaged[ifaceName]))
	for k := range ReadPeersFileKeys(ManagedKeysPath(r.dataDir, ifaceName)) {
		if !written[k] {
			m[k] = true
		}
	}
	data := keysContent(managedKeysHeader, m)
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
	stats, err := r.mgr.Stats(ifaceName)
	if err != nil {
		r.rememberManaged(ifaceName, iface, nil, false) // see SyncConf
		return fmt.Errorf("get kernel state: %w", err)
	}
	managed := r.rememberManaged(ifaceName, iface, r.unmanagedKeys(ifaceName, stats), true)

	kernel := make(map[string]PeerStats, len(stats))
	for _, s := range stats {
		kernel[s.PublicKey] = s
	}
	r.observeForeign(ifaceName, stats, managed)
	foreign := r.foreign[ifaceName]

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
