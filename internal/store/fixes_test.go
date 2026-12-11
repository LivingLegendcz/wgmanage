package store_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/token"
	"golang.org/x/crypto/hkdf"
	"gopkg.in/yaml.v3"
)

// legacyEncrypt reproduces the pre-v2 format (AES-GCM without AAD).
func legacyEncrypt(t *testing.T, plaintext string) string {
	key := make([]byte, 32)
	io.ReadFull(hkdf.New(sha256.New, []byte(testMaster), []byte("wgmanage-secrets-v1"), nil), key)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plaintext), nil))
}

// Finding #12: ciphertexts are bound to their record; legacy files are
// migrated and swapping encrypted values between peers is detected.
func TestSecretsAADAndMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "peers-secrets.yaml")
	legacy := map[string]any{"keys": map[string]any{
		"alice": map[string]string{"private_key": legacyEncrypt(t, "ALICE-PRIV"), "preshared_key": legacyEncrypt(t, "ALICE-PSK")},
		"bob":   map[string]string{"private_key": legacyEncrypt(t, "BOB-PRIV")},
	}}
	b, _ := yaml.Marshal(legacy)
	os.WriteFile(path, b, 0600)

	s, _ := store.NewSecretStore(dir, testMaster)
	if got, err := s.Get("alice"); err != nil || got.PrivateKey != "ALICE-PRIV" || got.PresharedKey != "ALICE-PSK" {
		t.Fatalf("legacy read: %+v %v", got, err)
	}
	migrated, err := s.Migrate()
	if err != nil || !migrated {
		t.Fatalf("migrate: %v %v", migrated, err)
	}
	if got, err := s.Get("bob"); err != nil || got.PrivateKey != "BOB-PRIV" {
		t.Fatalf("after migration: %+v %v", got, err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "version: 2") || strings.Count(string(raw), "v2:") != 3 {
		t.Fatalf("file not migrated:\n%s", raw)
	}

	// Swap bob's private key into alice's record → must fail to decrypt.
	var sf struct {
		Version int                      `yaml:"version"`
		Keys    map[string]*model.Secret `yaml:"keys"`
	}
	yaml.Unmarshal(raw, &sf)
	sf.Keys["alice"].PrivateKey = sf.Keys["bob"].PrivateKey
	b, _ = yaml.Marshal(sf)
	os.WriteFile(path, b, 0600)
	if _, err := s.Get("alice"); err == nil || errors.Is(err, store.ErrSecretNotFound) {
		t.Fatalf("swapped ciphertext accepted (err=%v)", err)
	}

	// A legacy value smuggled into a v2 file is rejected too.
	sf.Keys["alice"].PrivateKey = legacyEncrypt(t, "EVIL")
	b, _ = yaml.Marshal(sf)
	os.WriteFile(path, b, 0600)
	if _, err := s.Get("alice"); err == nil {
		t.Fatal("legacy value accepted in a v2 file")
	}

	if _, err := s.Get("nobody"); !errors.Is(err, store.ErrSecretNotFound) {
		t.Fatalf("missing secret: got %v, want ErrSecretNotFound", err)
	}
}

// Finding 12: legacy plaintext tokens are converted to hashes, get a new ID
// and a bounded expiry.
func TestLegacyTokensMigrated(t *testing.T) {
	dir := t.TempDir()
	tok, _ := token.Generate("p1", testMaster)
	far := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	b, _ := yaml.Marshal(map[string]any{"tokens": []map[string]any{
		{"id": tok[:8], "peer_id": "p1", "token": tok, "expires_at": far, "used": false},
	}})
	os.WriteFile(filepath.Join(dir, "tokens.yaml"), b, 0600)

	ts := store.NewTokenStore(dir)
	changed, err := ts.Migrate()
	if err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "tokens.yaml"))
	if strings.Contains(string(raw), tok) || strings.Contains(string(raw), "token:") || strings.Contains(string(raw), tok[:8]) {
		t.Fatalf("plaintext token left in tokens.yaml:\n%s", raw)
	}
	got, ok, err := ts.Get(tok)
	if err != nil || !ok {
		t.Fatalf("migrated token not found: %v", err)
	}
	if got.ExpiresAt.After(time.Now().Add(store.MaxTokenTTL + time.Minute)) {
		t.Fatalf("expiry not capped: %v", got.ExpiresAt)
	}
	if n, err := ts.RevokeForPeer("p1"); err != nil || n != 1 {
		t.Fatalf("RevokeForPeer: %d %v", n, err)
	}
	if _, ok, _ := ts.Claim(tok); ok {
		t.Fatal("revoked token claimed")
	}
}

func ownerOf(t *testing.T, p string) int {
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return int(fi.Sys().(*syscall.Stat_t).Uid)
}

// Finding 2 (high): `sudo wgmanage …` must not leave root-owned files the
// service cannot read.
func TestRootWritesKeepDataDirOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const svc = 65534 // nobody
	dir := t.TempDir()
	os.Chown(dir, svc, svc)
	// Left over from an older version run with sudo.
	os.WriteFile(filepath.Join(dir, "tokens.yaml"), []byte("tokens: []\n"), 0600)
	os.WriteFile(filepath.Join(dir, "peers.yaml.lock"), nil, 0600)

	fixed, err := store.FixOwnership(dir)
	if err != nil || len(fixed) != 2 {
		t.Fatalf("FixOwnership: %v %v", fixed, err)
	}

	peers := store.NewPeerStore(dir)
	if err := peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	secrets, _ := store.NewSecretStore(dir, testMaster)
	if err := secrets.Set("p", &model.Secret{PrivateKey: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.NewTokenStore(dir).Issue("p", testMaster, time.Hour); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if uid := ownerOf(t, filepath.Join(dir, e.Name())); uid != svc {
			t.Errorf("%s owned by uid %d, want %d", e.Name(), uid, svc)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, "peers-secrets.yaml")); fi.Mode().Perm() != 0600 {
		t.Errorf("secrets mode %v", fi.Mode().Perm())
	}
}
