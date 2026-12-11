package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"golang.org/x/crypto/hkdf"
	"gopkg.in/yaml.v3"
)

// ErrSecretNotFound means no secret is stored for the ID (e.g. a peer
// imported without keys). Every other error from SecretStore.Get means the
// secrets could not be read or decrypted (permissions, wrong master_secret,
// corrupted file) and callers must not treat it as "no key".
var ErrSecretNotFound = errors.New("secret not found")

// secretsFormatV2 marks files in which every value is "v2:" encrypted with
// AAD bound to the record ID and field. Legacy (AAD-less) values are then
// rejected, so encrypted keys cannot be swapped between records.
const (
	secretsFormatV2 = 2
	v2Prefix        = "v2:"
)

type SecretsFile struct {
	Version int                      `yaml:"version,omitempty"`
	Keys    map[string]*model.Secret `yaml:"keys"`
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
	if !ok || enc == nil {
		return nil, fmt.Errorf("%w: %s", ErrSecretNotFound, id)
	}
	return s.decryptSecret(sf.Version, id, enc)
}

func (s *SecretStore) decryptSecret(version int, id string, enc *model.Secret) (*model.Secret, error) {
	sec := &model.Secret{}
	if enc.PrivateKey != "" {
		priv, err := s.decrypt(version, id, "private_key", enc.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt private key for %s: %w", id, err)
		}
		sec.PrivateKey = priv
	}
	if enc.PresharedKey != "" {
		psk, err := s.decrypt(version, id, "preshared_key", enc.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt preshared key for %s: %w", id, err)
		}
		sec.PresharedKey = psk
	}
	return sec, nil
}

// migrate re-encrypts every legacy (AAD-less) value in sf with AAD.
func (s *SecretStore) migrate(sf *SecretsFile) error {
	if sf.Version >= secretsFormatV2 {
		return nil
	}
	for id, enc := range sf.Keys {
		if enc == nil {
			delete(sf.Keys, id)
			continue
		}
		plain, err := s.decryptSecret(sf.Version, id, enc)
		if err != nil {
			return err
		}
		re, err := s.encryptSecret(id, plain)
		if err != nil {
			return err
		}
		sf.Keys[id] = re
	}
	sf.Version = secretsFormatV2
	return nil
}

// Migrate converts a legacy secrets file to the v2 format (AAD bound to the
// record). No-op when the file is already migrated or does not exist.
func (s *SecretStore) Migrate() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return false, fmt.Errorf("lock secrets: %w", err)
	}
	defer lock.Unlock()
	if _, err := os.Stat(s.path); os.IsNotExist(err) {
		return false, nil
	}
	sf, err := s.load()
	if err != nil {
		return false, err
	}
	if sf.Version >= secretsFormatV2 {
		return false, nil
	}
	if err := s.migrate(sf); err != nil {
		return false, err
	}
	return true, s.save(sf)
}

func (s *SecretStore) encryptSecret(id string, sec *model.Secret) (*model.Secret, error) {
	enc := &model.Secret{}
	if sec.PrivateKey != "" {
		v, err := s.encrypt(id, "private_key", sec.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("encrypt private key: %w", err)
		}
		enc.PrivateKey = v
	}
	if sec.PresharedKey != "" {
		v, err := s.encrypt(id, "preshared_key", sec.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("encrypt preshared key: %w", err)
		}
		enc.PresharedKey = v
	}
	return enc, nil
}

func (s *SecretStore) Set(id string, sec *model.Secret) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock secrets: %w", err)
	}
	defer lock.Unlock()

	sf, err := s.load()
	if err != nil {
		return err
	}
	if err := s.migrate(sf); err != nil {
		return err
	}
	enc, err := s.encryptSecret(id, sec)
	if err != nil {
		return err
	}
	sf.Keys[id] = enc
	return s.save(sf)
}

func (s *SecretStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock := newLock(s.path)
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock secrets: %w", err)
	}
	defer lock.Unlock()

	sf, err := s.load()
	if err != nil {
		return err
	}
	if _, ok := sf.Keys[id]; !ok {
		return nil
	}
	if err := s.migrate(sf); err != nil {
		return err
	}
	delete(sf.Keys, id)
	return s.save(sf)
}

// save writes atomically — crash during write cannot corrupt existing file.
func (s *SecretStore) save(sf *SecretsFile) error {
	return atomicWriteFile(s.path, sf, 0600)
}

// aad binds a ciphertext to its record and field.
func aad(id, field string) []byte { return []byte("wgmanage-secret\x00" + id + "\x00" + field) }

func (s *SecretStore) encrypt(id, field, plaintext string) (string, error) {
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
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), aad(id, field))
	return v2Prefix + base64.StdEncoding.EncodeToString(ct), nil
}

func (s *SecretStore) decrypt(version int, id, field, ciphertext string) (string, error) {
	var additional []byte
	if rest, ok := strings.CutPrefix(ciphertext, v2Prefix); ok {
		ciphertext, additional = rest, aad(id, field)
	} else if version >= secretsFormatV2 {
		return "", fmt.Errorf("legacy value without record binding in a v2 secrets file")
	}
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
	pt, err := gcm.Open(nil, nonce, ct, additional)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	return string(pt), nil
}
