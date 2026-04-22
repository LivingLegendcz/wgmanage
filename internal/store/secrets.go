package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/gofrs/flock"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"golang.org/x/crypto/hkdf"
	"gopkg.in/yaml.v3"
)

type SecretsFile struct {
	Keys map[string]*model.Secret `yaml:"keys"`
}

type SecretStore struct {
	mu   sync.RWMutex
	path string
	key  []byte
}

func NewSecretStore(dataDir, masterSecret string) (*SecretStore, error) {
	dk := make([]byte, 32)
	r := hkdf.New(sha256.New, []byte(masterSecret), []byte("wgmanage-secrets-v1"), nil)
	if _, err := io.ReadFull(r, dk); err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return &SecretStore{
		path: filepath.Join(dataDir, "peers-secrets.yaml"),
		key:  dk,
	}, nil
}

func (s *SecretStore) load() (*SecretsFile, error) {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return &SecretsFile{Keys: map[string]*model.Secret{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read peers-secrets.yaml: %w", err)
	}
	var sf SecretsFile
	if err := yaml.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("parse peers-secrets.yaml: %w", err)
	}
	if sf.Keys == nil {
		sf.Keys = map[string]*model.Secret{}
	}
	return &sf, nil
}

func (s *SecretStore) Get(id string) (*model.Secret, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sf, err := s.load()
	if err != nil {
		return nil, err
	}
	enc, ok := sf.Keys[id]
	if !ok {
		return nil, fmt.Errorf("secret for %s not found", id)
	}
	priv, err := s.decrypt(enc.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt private key for %s: %w", id, err)
	}
	sec := &model.Secret{PrivateKey: priv}
	if enc.PresharedKey != "" {
		psk, err := s.decrypt(enc.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt preshared key for %s: %w", id, err)
		}
		sec.PresharedKey = psk
	}
	return sec, nil
}

func (s *SecretStore) Set(id string, sec *model.Secret) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := flock.New(s.path + ".lock")
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock secrets: %w", err)
	}
	defer lock.Unlock()

	sf, err := s.load()
	if err != nil {
		return err
	}
	encPriv, err := s.encrypt(sec.PrivateKey)
	if err != nil {
		return fmt.Errorf("encrypt private key: %w", err)
	}
	enc := &model.Secret{PrivateKey: encPriv}
	if sec.PresharedKey != "" {
		encPSK, err := s.encrypt(sec.PresharedKey)
		if err != nil {
			return fmt.Errorf("encrypt preshared key: %w", err)
		}
		enc.PresharedKey = encPSK
	}
	sf.Keys[id] = enc
	return s.save(sf)
}

func (s *SecretStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := flock.New(s.path + ".lock")
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock secrets: %w", err)
	}
	defer lock.Unlock()

	sf, err := s.load()
	if err != nil {
		return err
	}
	delete(sf.Keys, id)
	return s.save(sf)
}

// save writes atomically — crash during write cannot corrupt existing file.
func (s *SecretStore) save(sf *SecretsFile) error {
	return atomicWriteFile(s.path, sf, 0600)
}

func (s *SecretStore) encrypt(plaintext string) (string, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

func (s *SecretStore) decrypt(ciphertext string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 decode: %w", err)
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(data) < gcm.NonceSize() {
		return "", fmt.Errorf("ciphertext too short")
	}
	nonce, ct := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	return string(pt), nil
}
