package store

import (
	"crypto/subtle"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gofrs/flock"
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
	return &tf, nil
}

// withLock runs fn under the in-process mutex and the cross-process flock.
func (s *TokenStore) withLock(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock := flock.New(s.path + ".lock")
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock tokens: %w", err)
	}
	defer lock.Unlock()
	return fn()
}

// matches reports whether the stored token t corresponds to the plaintext tok.
func matches(t *model.Token, tok string) bool {
	if t.Hash != "" {
		return subtle.ConstantTimeCompare([]byte(t.Hash), []byte(token.Hash(tok))) == 1
	}
	// Legacy entry written before tokens were hashed.
	return t.Token != "" && subtle.ConstantTimeCompare([]byte(t.Token), []byte(tok)) == 1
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
