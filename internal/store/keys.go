package store

import (
	"errors"
	"fmt"

	"github.com/LivingLegendcz/wgmanage/internal/model"
)

// ErrDuplicatePublicKey is returned when a public key is already used by
// another peer (WireGuard identifies peers by public key).
var ErrDuplicatePublicKey = errors.New("public key is already used by another peer")

// ErrPeerKeyChanged is returned by ReplacePeerKey when the peer's key is no
// longer the one the caller expected.
var ErrPeerKeyChanged = errors.New("the peer's key was changed in the meantime")

// PublicKeyInUse reports whether pub belongs to any peer other than exceptID.
func (pf *PeersFile) PublicKeyInUse(pub, exceptID string) bool {
	for _, iface := range pf.Interfaces {
		if iface.ServerPublicKey == pub {
			return true
		}
		for _, p := range iface.Peers {
			if p.PublicKey == pub && p.ID != exceptID {
				return true
			}
		}
	}
	return false
}

// ReplacePeerKey atomically sets a new public key (and key origin) for a
// peer, refusing keys already used elsewhere. It returns the peer as it was
// before and after the change.
//
// expected is the key the caller saw when it decided to replace it: if the
// peer's key changed since (e.g. an admin rotated it), nothing is changed and
// ErrPeerKeyChanged is returned. An empty expected skips the check.
func (s *PeerStore) ReplacePeerKey(ifaceName, peerID, expected, pub, origin string) (before, after model.Peer, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return before, after, fmt.Errorf("lock peers.yaml: %w", err)
	}
	defer lock.Unlock()

	pf, err := s.Load()
	if err != nil {
		return before, after, err
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		return before, after, fmt.Errorf("interface %s not found", ifaceName)
	}
	if pf.PublicKeyInUse(pub, peerID) {
		return before, after, ErrDuplicatePublicKey
	}
	for i := range iface.Peers {
		p := &iface.Peers[i]
		if p.ID != peerID {
			continue
		}
		if expected != "" && p.PublicKey != expected {
			return before, after, ErrPeerKeyChanged
		}
		before = *p
		p.PublicKey = pub
		p.KeyOrigin = origin
		after = *p
		return before, after, atomicWriteFile(s.path, pf, 0644)
	}
	return before, after, fmt.Errorf("peer %s not found in %s", peerID, ifaceName)
}
