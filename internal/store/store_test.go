package store_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

const testMaster = "412e7967dbac39cd0dab75e53c1eaef9e40d79103be0250ff716b535909afe2e"

func TestSecretStore(t *testing.T) {
	dir := t.TempDir()

	secrets, err := store.NewSecretStore(dir, testMaster)
	if err != nil {
		t.Fatal(err)
	}

	kp, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	if err := secrets.Set("peer1", &model.Secret{PrivateKey: kp.PrivateKey, PresharedKey: kp.PresharedKey}); err != nil {
		t.Fatal("Set:", err)
	}

	got, err := secrets.Get("peer1")
	if err != nil {
		t.Fatal("Get:", err)
	}
	if got.PrivateKey != kp.PrivateKey {
		t.Errorf("private key mismatch: got %s, want %s", got.PrivateKey, kp.PrivateKey)
	}
	if got.PresharedKey != kp.PresharedKey {
		t.Errorf("preshared key mismatch")
	}

	// Test delete
	if err := secrets.Delete("peer1"); err != nil {
		t.Fatal("Delete:", err)
	}
	if _, err := secrets.Get("peer1"); err == nil {
		t.Error("expected error after delete")
	}
}

func TestPeerStore(t *testing.T) {
	dir := t.TempDir()

	// Write a minimal peers.yaml
	content := `interfaces:
  wg0:
    name: wg0
    subnet: "10.10.0.0/24"
    listen_port: 51820
    endpoint: "vpn.example.com:51820"
    dns: "1.1.1.1"
    peers: []
`
	os.WriteFile(dir+"/peers.yaml", []byte(content), 0644)

	peers := store.NewPeerStore(dir)
	pf, err := peers.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.Interfaces) != 1 {
		t.Fatalf("expected 1 interface, got %d", len(pf.Interfaces))
	}

	iface := pf.Interfaces["wg0"]
	peer := model.Peer{
		ID:         "peer-123",
		Name:       "martin-laptop",
		PublicKey:  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		AllowedIPs: "10.10.0.2/32",
		Enabled:    true,
		CreatedAt:  time.Now().UTC(),
	}
	if err := peers.AddPeer("wg0", iface, peer); err != nil {
		t.Fatal("AddPeer:", err)
	}

	pf2, err := peers.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(pf2.Interfaces["wg0"].Peers) != 1 {
		t.Fatalf("expected 1 peer, got %d", len(pf2.Interfaces["wg0"].Peers))
	}
	if pf2.Interfaces["wg0"].Peers[0].Name != "martin-laptop" {
		t.Errorf("wrong peer name: %s", pf2.Interfaces["wg0"].Peers[0].Name)
	}

	// Test UpdatePeer
	if err := peers.UpdatePeer("wg0", "peer-123", func(p *model.Peer) error {
		p.Enabled = false
		return nil
	}); err != nil {
		t.Fatal("UpdatePeer:", err)
	}
	pf3, _ := peers.Load()
	if pf3.Interfaces["wg0"].Peers[0].Enabled {
		t.Error("peer should be disabled")
	}

	// Test DeletePeer
	if err := peers.DeletePeer("wg0", "peer-123"); err != nil {
		t.Fatal("DeletePeer:", err)
	}
	pf4, _ := peers.Load()
	if len(pf4.Interfaces["wg0"].Peers) != 0 {
		t.Errorf("expected 0 peers after delete, got %d", len(pf4.Interfaces["wg0"].Peers))
	}
}

func TestTokenStore(t *testing.T) {
	dir := t.TempDir()
	tokens := store.NewTokenStore(dir)

	tok := model.Token{
		ID:        "t1",
		PeerID:    "peer-123",
		Token:     "secret-token-value",
		ExpiresAt: time.Now().Add(24 * time.Hour),
		Used:      false,
	}
	if err := tokens.Add(tok); err != nil {
		t.Fatal("Add:", err)
	}

	// First claim should succeed
	claimed, ok, err := tokens.Claim("secret-token-value")
	if err != nil {
		t.Fatal("Claim:", err)
	}
	if !ok {
		t.Fatal("expected claim to succeed")
	}
	if claimed.PeerID != "peer-123" {
		t.Errorf("wrong peer ID")
	}

	// Second claim should fail (already used)
	_, ok2, err := tokens.Claim("secret-token-value")
	if err != nil {
		t.Fatal(err)
	}
	if ok2 {
		t.Error("second claim should fail (token already used)")
	}
}

func TestTokenStoreIssueStoresOnlyHash(t *testing.T) {
	dir := t.TempDir()
	tokens := store.NewTokenStore(dir)
	tok, rec, err := tokens.Issue("peer-1", "master", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "tokens.yaml"))
	if strings.Contains(string(raw), tok) {
		t.Fatal("plaintext token written to tokens.yaml")
	}
	if got, ok, _ := tokens.Get(tok); !ok || got.ID != rec.ID {
		t.Fatal("token lookup by plaintext failed")
	}
	if _, _, err := tokens.Issue("peer-1", "master", -time.Hour); err == nil {
		t.Fatal("negative TTL accepted")
	}
	if _, _, err := tokens.Issue("peer-1", "master", 365*24*time.Hour); err == nil {
		t.Fatal("excessive TTL accepted")
	}
	if err := tokens.Revoke(rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := tokens.Claim(tok); ok {
		t.Fatal("revoked token claimed")
	}
}

func TestWriteBackupFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "peers.yaml"), []byte("interfaces: {}\n"), 0644)
	os.WriteFile(filepath.Join(dir, "tokens.yaml"), []byte("tokens: []\n"), 0600)
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := store.WriteBackupFile(out, dir); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(out)
	if st.Mode().Perm() != 0600 {
		t.Fatalf("backup permissions = %o, want 600", st.Mode().Perm())
	}
}
