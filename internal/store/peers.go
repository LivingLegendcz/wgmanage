package store

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"gopkg.in/yaml.v3"
)

type PeersFile struct {
	Interfaces map[string]*model.Interface `yaml:"interfaces"`
}

// PeerStore wraps YAML storage for peers.
// mu is an in-process mutex; flock handles cross-process coordination.
// Both must be held for write operations to prevent IP collisions
// when concurrent HTTP goroutines call AddPeer simultaneously.
type PeerStore struct {
	mu   sync.Mutex
	path string
}

func NewPeerStore(dataDir string) *PeerStore {
	return &PeerStore{path: filepath.Join(dataDir, "peers.yaml")}
}

func (s *PeerStore) Path() string { return s.path }

func (s *PeerStore) Load() (*PeersFile, error) {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return &PeersFile{Interfaces: map[string]*model.Interface{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read peers.yaml: %w", err)
	}
	var pf PeersFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return nil, fmt.Errorf("parse peers.yaml: %w", err)
	}
	if pf.Interfaces == nil {
		pf.Interfaces = map[string]*model.Interface{}
	}
	return &pf, nil
}

// AddPeerAutoIP allocates the next free IP and adds the peer atomically.
// IP calculation and write happen under the same in-process + flock lock,
// preventing two concurrent requests from allocating the same address.
// Returns the allocated AllowedIPs string (e.g. "10.10.0.3/32").
func (s *PeerStore) AddPeerAutoIP(ifaceName string, p model.Peer) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return "", fmt.Errorf("lock peers.yaml: %w", err)
	}
	defer lock.Unlock()

	pf, err := s.Load()
	if err != nil {
		return "", err
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		return "", fmt.Errorf("interface %s not found", ifaceName)
	}

	nextIP, err := NextFreeIP(iface)
	if err != nil {
		return "", err
	}

	p.AllowedIPs = nextIP
	iface.Peers = append(iface.Peers, p)
	return nextIP, atomicWriteFile(s.path, pf, 0644)
}

// AddPeer adds a peer with a pre-set AllowedIPs (used by reconciler/CLI when IP is known).
func (s *PeerStore) AddPeer(ifaceName string, iface *model.Interface, p model.Peer) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock peers.yaml: %w", err)
	}
	defer lock.Unlock()

	pf, err := s.Load()
	if err != nil {
		return err
	}
	if _, ok := pf.Interfaces[ifaceName]; !ok {
		pf.Interfaces[ifaceName] = iface
	}
	pf.Interfaces[ifaceName].Peers = append(pf.Interfaces[ifaceName].Peers, p)
	return atomicWriteFile(s.path, pf, 0644)
}

func (s *PeerStore) UpdatePeer(ifaceName, peerID string, fn func(*model.Peer) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock peers.yaml: %w", err)
	}
	defer lock.Unlock()

	pf, err := s.Load()
	if err != nil {
		return err
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		return fmt.Errorf("interface %s not found", ifaceName)
	}
	for i := range iface.Peers {
		if iface.Peers[i].ID == peerID {
			if err := fn(&iface.Peers[i]); err != nil {
				return err
			}
			return atomicWriteFile(s.path, pf, 0644)
		}
	}
	return fmt.Errorf("peer %s not found in %s", peerID, ifaceName)
}

func (s *PeerStore) DeletePeer(ifaceName, peerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock peers.yaml: %w", err)
	}
	defer lock.Unlock()

	pf, err := s.Load()
	if err != nil {
		return err
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		return fmt.Errorf("interface %s not found", ifaceName)
	}
	out := iface.Peers[:0]
	for _, p := range iface.Peers {
		if p.ID != peerID {
			out = append(out, p)
		}
	}
	iface.Peers = out
	services := iface.Services[:0]
	for _, sv := range iface.Services {
		if sv.PeerID != peerID {
			services = append(services, sv)
		}
	}
	iface.Services = services
	return atomicWriteFile(s.path, pf, 0644)
}

func (s *PeerStore) UpdateInterfaceEndpoint(name, endpoint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock peers.yaml: %w", err)
	}
	defer lock.Unlock()

	pf, err := s.Load()
	if err != nil {
		return err
	}
	iface, ok := pf.Interfaces[name]
	if !ok {
		return fmt.Errorf("interface %s not found", name)
	}
	iface.Endpoint = endpoint
	return atomicWriteFile(s.path, pf, 0644)
}

func (s *PeerStore) AddInterface(name string, iface model.Interface) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock peers.yaml: %w", err)
	}
	defer lock.Unlock()

	pf, err := s.Load()
	if err != nil {
		return err
	}
	if _, exists := pf.Interfaces[name]; exists {
		return fmt.Errorf("interface %s already exists", name)
	}
	pf.Interfaces[name] = &iface
	return atomicWriteFile(s.path, pf, 0644)
}

// NextFreeIP finds the next unallocated host address in the interface
// subnet. Reserved: the network address, the IPv4 broadcast address, the
// first host (default server address), the server's own Address (e.g. .254
// from an imported config) and every address any peer already routes.
func NextFreeIP(iface *model.Interface) (string, error) {
	prefix, err := netip.ParsePrefix(iface.Subnet)
	if err != nil {
		return "", fmt.Errorf("parse subnet %s: %w", iface.Subnet, err)
	}
	prefix = prefix.Masked()
	used := map[netip.Addr]bool{prefix.Addr(): true}
	first := prefix.Addr().Next()
	used[first] = true
	if sa, err := netip.ParsePrefix(iface.Address); err == nil {
		used[sa.Addr().Unmap()] = true
	}
	// Networks a peer routes inside the subnet (e.g. a site-to-site peer
	// with 10.10.0.64/26) are reserved as a whole: an address in them would
	// overlap that peer.
	var routed []netip.Prefix
	for _, p := range iface.Peers {
		for _, pr := range p.AllowedPrefixes() {
			used[pr.Addr().Unmap()] = true
			if pr.Bits() < pr.Addr().BitLen() && pr.Overlaps(prefix) {
				routed = append(routed, pr.Masked())
			}
		}
	}
	inRouted := func(a netip.Addr) bool {
		for _, r := range routed {
			if r.Contains(a) {
				return true
			}
		}
		return false
	}
	hostBits := "/32"
	if prefix.Addr().Is6() {
		hostBits = "/128"
	}
	for addr := first.Next(); prefix.Contains(addr); addr = addr.Next() {
		if used[addr] || inRouted(addr) {
			continue
		}
		if addr.Is4() && !prefix.Contains(addr.Next()) {
			break // IPv4 broadcast address
		}
		return addr.String() + hostBits, nil
	}
	return "", fmt.Errorf("no free addresses in %s", iface.Subnet)
}

// SaveBatch loads the peers file, calls fn with a pointer to it, and saves atomically
// only when fn returns true. Useful for batching multiple in-memory edits into one write.
func (s *PeerStore) SaveBatch(fn func(*PeersFile) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock peers.yaml: %w", err)
	}
	defer lock.Unlock()

	pf, err := s.Load()
	if err != nil {
		return err
	}
	if fn(pf) {
		return atomicWriteFile(s.path, pf, 0644)
	}
	return nil
}
