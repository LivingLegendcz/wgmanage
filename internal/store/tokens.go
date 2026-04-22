package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gofrs/flock"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"gopkg.in/yaml.v3"
)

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

func (s *TokenStore) Add(t model.Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := flock.New(s.path + ".lock")
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock tokens: %w", err)
	}
	defer lock.Unlock()

	tf, err := s.load()
	if err != nil {
		return err
	}
	tf.Tokens = append(tf.Tokens, t)
	return s.save(tf)
}

// Claim marks a token as used atomically. Returns the token and true if successful.
// Returns false if the token is not found, already used, or expired.
func (s *TokenStore) Claim(tokenStr string) (model.Token, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := flock.New(s.path + ".lock")
	if err := lock.Lock(); err != nil {
		return model.Token{}, false, fmt.Errorf("lock tokens: %w", err)
	}
	defer lock.Unlock()

	tf, err := s.load()
	if err != nil {
		return model.Token{}, false, err
	}
	for i := range tf.Tokens {
		t := &tf.Tokens[i]
		if t.Token == tokenStr {
			if t.Used || time.Now().After(t.ExpiresAt) {
				return *t, false, nil
			}
			t.Used = true
			if err := s.save(tf); err != nil {
				return model.Token{}, false, err
			}
			return *t, true, nil
		}
	}
	return model.Token{}, false, nil
}

func (s *TokenStore) Get(tokenStr string) (model.Token, bool, error) {
	tf, err := s.load()
	if err != nil {
		return model.Token{}, false, err
	}
	for _, t := range tf.Tokens {
		if t.Token == tokenStr {
			return t, true, nil
		}
	}
	return model.Token{}, false, nil
}

func (s *TokenStore) Revoke(tokenStr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := flock.New(s.path + ".lock")
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock tokens: %w", err)
	}
	defer lock.Unlock()

	tf, err := s.load()
	if err != nil {
		return err
	}
	for i := range tf.Tokens {
		if tf.Tokens[i].Token == tokenStr {
			tf.Tokens[i].Used = true
			return s.save(tf)
		}
	}
	return fmt.Errorf("token not found")
}

func (s *TokenStore) ForPeer(peerID string) ([]model.Token, error) {
	tf, err := s.load()
	if err != nil {
		return nil, err
	}
	var out []model.Token
	for _, t := range tf.Tokens {
		if t.PeerID == peerID {
			out = append(out, t)
		}
	}
	return out, nil
}

// Purge removes expired and used tokens.
func (s *TokenStore) Purge() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := flock.New(s.path + ".lock")
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock tokens: %w", err)
	}
	defer lock.Unlock()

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
}

// save writes atomically — crash during write cannot corrupt existing file.
func (s *TokenStore) save(tf *TokensFile) error {
	return atomicWriteFile(s.path, tf, 0600)
}
