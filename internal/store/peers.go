package store

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"github.com/gofrs/flock"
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

	lock := flock.New(s.path + ".lock")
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

	var usedIPs []string
	for _, existing := range iface.Peers {
		ip := existing.AllowedIPs
		if len(ip) > 3 && ip[len(ip)-3:] == "/32" {
			ip = ip[:len(ip)-3]
		}
		usedIPs = append(usedIPs, ip)
	}

	nextIP, err := nextFreeIP(iface.Subnet, usedIPs)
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

	lock := flock.New(s.path + ".lock")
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

	lock := flock.New(s.path + ".lock")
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

	lock := flock.New(s.path + ".lock")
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
	return atomicWriteFile(s.path, pf, 0644)
}

func (s *PeerStore) UpdateInterfaceEndpoint(name, endpoint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := flock.New(s.path + ".lock")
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

	lock := flock.New(s.path + ".lock")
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

// nextFreeIP finds the next unallocated host address in subnet.
// It skips .0 (network), .1 (server), and any address already in used.
func nextFreeIP(subnet string, used []string) (string, error) {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", fmt.Errorf("parse subnet %s: %w", subnet, err)
	}
	prefix = prefix.Masked()
	usedSet := make(map[netip.Addr]bool, len(used))
	for _, u := range used {
		if a, err := netip.ParseAddr(u); err == nil {
			usedSet[a.Unmap()] = true
		}
	}
	serverIP := prefix.Addr().Next()
	usedSet[serverIP] = true
	addr := serverIP.Next() // start at .2
	for prefix.Contains(addr) {
		if !addr.IsLoopback() && !usedSet[addr] {
			return addr.String() + "/32", nil
		}
		addr = addr.Next()
	}
	return "", fmt.Errorf("no free addresses in %s", subnet)
}

// SaveBatch loads the peers file, calls fn with a pointer to it, and saves atomically
// only when fn returns true. Useful for batching multiple in-memory edits into one write.
func (s *PeerStore) SaveBatch(fn func(*PeersFile) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := flock.New(s.path + ".lock")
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

// atomicWriteFile marshals v to YAML and writes atomically via tmp+rename.
// Random suffix prevents collisions if multiple processes write concurrently.
func atomicWriteFile(path string, v any, perm os.FileMode) error {
	data, err := yaml.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal yaml: %w", err)
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return fmt.Errorf("rand suffix: %w", err)
	}
	tmp := path + "." + hex.EncodeToString(suffix) + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename tmp→%s: %w", path, err)
	}
	return nil
}
