package store

import (
	"crypto/subtle"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/token"
	"gopkg.in/yaml.v3"
)

// MaxTokenTTL is the longest validity accepted for a claim link.
const MaxTokenTTL = 30 * 24 * time.Hour

type TokensFile struct {
	Tokens []model.Token `yaml:"tokens"`
}

type TokenStore struct {
	mu   sync.Mutex
	path string

	// pending caches the hashes of claimable tokens for Pending, rebuilt
	// when tokens.yaml changes (modification time or size).
	pendingMu   sync.Mutex
	pendingMod  time.Time
	pendingSize int64
	pendingOK   bool
	pending     map[string]time.Time // hash → expiry
}

func NewTokenStore(dataDir string) *TokenStore {
	return &TokenStore{path: filepath.Join(dataDir, "tokens.yaml")}
}

func (s *TokenStore) load() (*TokensFile, error) {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return &TokensFile{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read tokens.yaml: %w", err)
	}
	var tf TokensFile
	if err := yaml.Unmarshal(data, &tf); err != nil {
		return nil, fmt.Errorf("parse tokens.yaml: %w", err)
	}
	migrateLegacyTokens(&tf, time.Now())
	return &tf, nil
}

// migrateLegacyTokens converts plaintext tokens written by versions before
// hashing: the plaintext is replaced by its hash, the ID (which used to be a
// prefix of the token) is regenerated and the expiry is capped to
// MaxTokenTTL from now. Reports whether anything changed.
func migrateLegacyTokens(tf *TokensFile, now time.Time) bool {
	changed := false
	for i := range tf.Tokens {
		t := &tf.Tokens[i]
		if t.Token == "" {
			continue
		}
		if t.Hash == "" {
			t.Hash = token.Hash(t.Token)
		}
		t.Token = ""
		t.ID = token.NewID()
		if limit := now.Add(MaxTokenTTL).UTC(); t.ExpiresAt.After(limit) {
			t.ExpiresAt = limit
		}
		changed = true
	}
	return changed
}

// Migrate rewrites tokens.yaml when it still contains legacy plaintext tokens.
func (s *TokenStore) Migrate() (bool, error) {
	var changed bool
	err := s.withLock(func() error {
		data, err := os.ReadFile(s.path)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tokens.yaml: %w", err)
		}
		var tf TokensFile
		if err := yaml.Unmarshal(data, &tf); err != nil {
			return fmt.Errorf("parse tokens.yaml: %w", err)
		}
		if changed = migrateLegacyTokens(&tf, time.Now()); changed {
			return s.save(&tf)
		}
		return nil
	})
	return changed, err
}

// RevokeForPeer invalidates every unused token of peerID. Called when the
// peer's keys are rotated, or the peer is disabled, expired or deleted: an
// old link must never hand out the new private key.
func (s *TokenStore) RevokeForPeer(peerID string) (int, error) {
	n := 0
	err := s.withLock(func() error {
		tf, err := s.load()
		if err != nil {
			return err
		}
		for i := range tf.Tokens {
			if tf.Tokens[i].PeerID == peerID && !tf.Tokens[i].Used {
				tf.Tokens[i].Used = true
				n++
			}
		}
		if n == 0 {
			return nil
		}
		return s.save(tf)
	})
	return n, err
}

// withLock runs fn under the in-process mutex and the cross-process flock.
func (s *TokenStore) withLock(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock tokens: %w", err)
	}
	defer lock.Unlock()
	return fn()
}

// matches reports whether the stored token t corresponds to the plaintext tok.
// Legacy plaintext entries are converted to hashes on load.
func matches(t *model.Token, tok string) bool {
	return t.Hash != "" && subtle.ConstantTimeCompare([]byte(t.Hash), []byte(token.Hash(tok))) == 1
}

// Issue creates a new HMAC-bound token for peerID, persists only its hash and
// returns the plaintext token together with the stored record.
func (s *TokenStore) Issue(peerID, masterSecret string, ttl time.Duration) (string, model.Token, error) {
	if ttl <= 0 || ttl > MaxTokenTTL {
		return "", model.Token{}, fmt.Errorf("token TTL must be between 1h and %s", MaxTokenTTL)
	}
	tok, err := token.Generate(peerID, masterSecret)
	if err != nil {
		return "", model.Token{}, err
	}
	t := model.Token{
		ID:        token.NewID(),
		PeerID:    peerID,
		Hash:      token.Hash(tok),
		ExpiresAt: time.Now().Add(ttl).UTC(),
	}
	if err := s.Add(t); err != nil {
		return "", model.Token{}, err
	}
	return tok, t, nil
}

func (s *TokenStore) Add(t model.Token) error {
	return s.withLock(func() error {
		tf, err := s.load()
		if err != nil {
			return err
		}
		tf.Tokens = append(tf.Tokens, t)
		return s.save(tf)
	})
}

// Claim marks a token as used atomically. Returns the token and true if successful.
// Returns false if the token is not found, already used, or expired.
//
// A successful claim also invalidates every other unused token of the same
// peer in the same write: once the config has been handed out, an older or
// leaked link must not be able to re-key the peer or fetch its key again.
func (s *TokenStore) Claim(tok string) (model.Token, bool, error) {
	var out model.Token
	var ok bool
	err := s.withLock(func() error {
		tf, err := s.load()
		if err != nil {
			return err
		}
		for i := range tf.Tokens {
			t := &tf.Tokens[i]
			if !matches(t, tok) {
				continue
			}
			out = *t
			if t.Used || time.Now().After(t.ExpiresAt) {
				return nil
			}
			t.Used = true
			for j := range tf.Tokens {
				if tf.Tokens[j].PeerID == t.PeerID {
					tf.Tokens[j].Used = true
				}
			}
			if err := s.save(tf); err != nil {
				return err
			}
			out.Used = true
			ok = true
			return nil
		}
		return nil
	})
	if err != nil {
		return model.Token{}, false, err
	}
	return out, ok, nil
}

// Get looks up a token by its plaintext value.
func (s *TokenStore) Get(tok string) (model.Token, bool, error) {
	tf, err := s.load()
	if err != nil {
		return model.Token{}, false, err
	}
	for i := range tf.Tokens {
		if matches(&tf.Tokens[i], tok) {
			return tf.Tokens[i], true, nil
		}
	}
	return model.Token{}, false, nil
}

// Pending reports whether tok is a stored, unused and unexpired token. It
// answers from an in-memory index of token hashes that is rebuilt only when
// tokens.yaml changes, so it is cheap enough to run before rate limits that
// protect the file. It is a hint for rate limiting only: the claim handlers
// still check the token in full.
func (s *TokenStore) Pending(tok string) bool {
	if tok == "" {
		return false
	}
	h := token.Hash(tok)
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	fi, err := os.Stat(s.path)
	switch {
	case os.IsNotExist(err):
		s.pending, s.pendingOK = nil, false
		return false
	case err != nil:
		return false
	}
	if !s.pendingOK || !fi.ModTime().Equal(s.pendingMod) || fi.Size() != s.pendingSize {
		tf, err := s.load()
		if err != nil {
			return false
		}
		m := make(map[string]time.Time, len(tf.Tokens))
		for _, t := range tf.Tokens {
			if t.Hash != "" && !t.Used {
				m[t.Hash] = t.ExpiresAt
			}
		}
		s.pending, s.pendingMod, s.pendingSize, s.pendingOK = m, fi.ModTime(), fi.Size(), true
	}
	exp, ok := s.pending[h]
	return ok && time.Now().Before(exp)
}

// Revoke invalidates a token identified by its ID.
func (s *TokenStore) Revoke(id string) error {
	return s.withLock(func() error {
		tf, err := s.load()
		if err != nil {
			return err
		}
		for i := range tf.Tokens {
			if tf.Tokens[i].ID == id {
				tf.Tokens[i].Used = true
				return s.save(tf)
			}
		}
		return fmt.Errorf("token not found")
	})
}

func (s *TokenStore) ForPeer(peerID string) ([]model.Token, error) {
	tf, err := s.load()
	if err != nil {
		return nil, err
	}
	out := []model.Token{}
	for _, t := range tf.Tokens {
		if t.PeerID == peerID {
			out = append(out, t)
		}
	}
	return out, nil
}

// Purge removes expired and used tokens.
func (s *TokenStore) Purge() error {
	return s.withLock(func() error {
		tf, err := s.load()
		if err != nil {
			return err
		}
		live := tf.Tokens[:0]
		now := time.Now()
		for _, t := range tf.Tokens {
			if !t.Used && now.Before(t.ExpiresAt) {
				live = append(live, t)
			}
		}
		tf.Tokens = live
		return s.save(tf)
	})
}

// save writes atomically — crash during write cannot corrupt existing file.
func (s *TokenStore) save(tf *TokensFile) error {
	return atomicWriteFile(s.path, tf, 0600)
}
