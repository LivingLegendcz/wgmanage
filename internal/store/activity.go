package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// ActivityGranularity is how much newer a handshake must be before the
// stored last-seen time is rewritten. Keeps activity.yaml from being written
// on every monitor tick.
const ActivityGranularity = time.Hour

// ActivityFile remembers when each peer was last seen. The kernel forgets
// handshakes on every restart of the interface, so this is the only way to
// tell "has not connected for 60 days" from "server was rebooted yesterday".
// Kept apart from peers.yaml: it changes on its own and is not configuration.
type ActivityFile struct {
	// TrackingSince is when wgmanage started recording activity. A peer
	// that was never seen counts as idle from max(created_at, TrackingSince),
	// so an upgrade does not make every old peer idle at once.
	TrackingSince time.Time            `yaml:"tracking_since"`
	LastSeen      map[string]time.Time `yaml:"last_seen"` // peer ID → last handshake
}

// ActivityStore is a small YAML store for ActivityFile (data_dir/activity.yaml).
type ActivityStore struct {
	mu   sync.Mutex
	path string
	data *ActivityFile // cache; the file is written only by this process
}

func NewActivityStore(dataDir string) *ActivityStore {
	return &ActivityStore{path: filepath.Join(dataDir, "activity.yaml")}
}

func (s *ActivityStore) load() (*ActivityFile, error) {
	if s.data != nil {
		return s.data, nil
	}
	af := &ActivityFile{}
	data, err := os.ReadFile(s.path)
	switch {
	case os.IsNotExist(err):
	case err != nil:
		return nil, fmt.Errorf("read activity.yaml: %w", err)
	default:
		if err := yaml.Unmarshal(data, af); err != nil {
			return nil, fmt.Errorf("parse activity.yaml: %w", err)
		}
	}
	if af.LastSeen == nil {
		af.LastSeen = map[string]time.Time{}
	}
	s.data = af
	return af, nil
}

// Snapshot returns a copy of the stored activity. TrackingSince is zero until
// the first Record.
func (s *ActivityStore) Snapshot() (ActivityFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	af, err := s.load()
	if err != nil {
		return ActivityFile{}, err
	}
	out := ActivityFile{TrackingSince: af.TrackingSince, LastSeen: make(map[string]time.Time, len(af.LastSeen))}
	for k, v := range af.LastSeen {
		out.LastSeen[k] = v
	}
	return out, nil
}

// Record stores the given handshake times (peer ID → time) and forgets peers
// not listed in known (deleted peers); known == nil keeps everyone. The file
// is written only when something changed by at least ActivityGranularity.
func (s *ActivityStore) Record(seen map[string]time.Time, known map[string]bool, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	af, err := s.load()
	if err != nil {
		return err
	}
	changed := false
	if af.TrackingSince.IsZero() {
		af.TrackingSince = now.UTC().Truncate(time.Second)
		changed = true
	}
	for id, t := range seen {
		if t.IsZero() || t.After(now.Add(time.Minute)) {
			continue
		}
		if old, ok := af.LastSeen[id]; !ok || t.Sub(old) >= ActivityGranularity {
			af.LastSeen[id] = t.UTC().Truncate(time.Second)
			changed = true
		}
	}
	if known != nil {
		for id := range af.LastSeen {
			if !known[id] {
				delete(af.LastSeen, id)
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	if err := atomicWriteFile(s.path, af, 0644); err != nil {
		s.data = nil // reload from disk next time
		return err
	}
	return nil
}

// IdleSince returns the time from which a peer counts as idle: its last
// handshake, or — when it was never seen — the later of its creation and the
// start of activity tracking.
func (a ActivityFile) IdleSince(peerID string, createdAt time.Time) time.Time {
	if t, ok := a.LastSeen[peerID]; ok {
		return t
	}
	if a.TrackingSince.After(createdAt) {
		return a.TrackingSince
	}
	return createdAt
}

// Seen reports whether the peer has ever been seen since tracking started.
func (a ActivityFile) Seen(peerID string) bool {
	_, ok := a.LastSeen[peerID]
	return ok
}
