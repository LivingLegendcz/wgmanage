package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

const (
	testMaster = "412e7967dbac39cd0dab75e53c1eaef9e40d79103be0250ff716b535909afe2e"
	testAPIKey = "test-api-key-123"
	testDomain = "vpn.test.example.com"
)

// mockManager satisfies wg.ManagerIface without needing a real WireGuard kernel interface.
// Handlers run concurrently, so the map is guarded by a mutex (the previous
// unguarded map made `go test -race` fail).
type mockManager struct {
	mu         sync.Mutex
	addedPeers map[string]wg.PeerConfig
	stats      []wg.PeerStats
	statsErr   error    // when set, Stats fails (interface down)
	removed    []string // keys passed to RemovePeer
}

func (m *mockManager) AddPeer(_ string, pc wg.PeerConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addedPeers[pc.PublicKey] = pc
	return nil
}
func (m *mockManager) RemovePeer(_, pubKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.addedPeers, pubKey)
	m.removed = append(m.removed, pubKey)
	return nil
}
func (m *mockManager) has(pubKey string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.addedPeers[pubKey]
	return ok
}
func (m *mockManager) Stats(_ string) ([]wg.PeerStats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.statsErr != nil {
		return nil, m.statsErr
	}
	return m.stats, nil
}
func (m *mockManager) DevicePublicKey(_ string) (string, error) {
	return "", fmt.Errorf("mock: no kernel interface")
}
func (m *mockManager) SetServerKey(_, _ string) error { return nil }
func (m *mockManager) Close() error                   { return nil }

func setupTestServer(t *testing.T) (*httptest.Server, *store.PeerStore, *store.SecretStore, *store.TokenStore) {
	t.Helper()
	dir := t.TempDir()

	os.WriteFile(dir+"/peers.yaml", []byte(`interfaces:
  wg0:
    name: wg0
    subnet: "10.10.0.0/24"
    listen_port: 51820
    endpoint: "vpn.test.example.com:51820"
    dns: "1.1.1.1"
    server_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    peers: []
`), 0644)

	peers := store.NewPeerStore(dir)
	secrets, err := store.NewSecretStore(dir, testMaster)
	if err != nil {
		t.Fatal(err)
	}
	tokens := store.NewTokenStore(dir)
	mgr := &mockManager{addedPeers: make(map[string]wg.PeerConfig)}
	recon := wg.NewReconciler(mgr, peers, secrets, dir)

	srv := api.NewServer(api.Options{
		Peers: peers, Secrets: secrets, Tokens: tokens, Mgr: mgr, Recon: recon,
		APIKey: testAPIKey, MasterSecret: testMaster,
		PublicBaseURL: "https://" + testDomain,
	})

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, peers, secrets, tokens
}

func TestHealthz(t *testing.T) {
	ts, _, _, _ := setupTestServer(t)
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("healthz: want 200, got %d", resp.StatusCode)
	}
}

func TestInterfaceList(t *testing.T) {
	ts, _, _, _ := setupTestServer(t)
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/interfaces", nil)
	req.Header.Set("Authorization", "Bearer "+testAPIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("list interfaces: want 200, got %d: %s", resp.StatusCode, body)
	}
	var result map[string]any
	json.NewDecoder(resp.Body).Decode(&result)
	if _, ok := result["wg0"]; !ok {
		t.Errorf("expected wg0 in response: %v", result)
	}
}

func TestAddPeerAndToken(t *testing.T) {
	ts, _, secrets, tokens := setupTestServer(t)

	// ── 1. Add a peer ──────────────────────────────────────────────────────
	req1, _ := http.NewRequest("POST", ts.URL+"/api/v1/interfaces/wg0/peers",
		bytes.NewBufferString(`{"name":"martin-laptop","notes":"test peer"}`))
	req1.Header.Set("Authorization", "Bearer "+testAPIKey)
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	if resp1.StatusCode != 200 {
		b, _ := io.ReadAll(resp1.Body)
		t.Fatalf("add peer: want 200, got %d: %s", resp1.StatusCode, b)
	}
	var peer model.Peer
	json.NewDecoder(resp1.Body).Decode(&peer)
	if peer.ID == "" {
		t.Fatal("peer ID is empty")
	}
	if peer.AllowedIPs != "10.10.0.2/32" {
		t.Errorf("expected IP 10.10.0.2/32, got %s", peer.AllowedIPs)
	}
	t.Logf("✓ Peer přidán: %s (%s) ID=%s", peer.Name, peer.AllowedIPs, peer.ID)

	// Verify secret stored + decryptable
	sec, err := secrets.Get(peer.ID)
	if err != nil {
		t.Fatal("secret not stored:", err)
	}
	if sec.PrivateKey == "" {
		t.Error("private key is empty")
	}
	t.Logf("✓ Secret uložen a dešifrován (privkey: %s...)", sec.PrivateKey[:16])

	// ── 2. List peers ──────────────────────────────────────────────────────
	req2, _ := http.NewRequest("GET", ts.URL+"/api/v1/interfaces/wg0/peers", nil)
	req2.Header.Set("Authorization", "Bearer "+testAPIKey)
	resp2, _ := http.DefaultClient.Do(req2)
	if resp2.StatusCode != 200 {
		t.Errorf("list peers: want 200, got %d", resp2.StatusCode)
	}
	t.Logf("✓ Peer list OK")

	// ── 3. Generate claim token ────────────────────────────────────────────
	req3, _ := http.NewRequest("POST",
		fmt.Sprintf("%s/api/v1/interfaces/wg0/peers/%s/tokens", ts.URL, peer.ID),
		bytes.NewBufferString(`{"delivery":"link","ttl_hours":24}`))
	req3.Header.Set("Authorization", "Bearer "+testAPIKey)
	req3.Header.Set("Content-Type", "application/json")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	if resp3.StatusCode != 200 {
		b, _ := io.ReadAll(resp3.Body)
		t.Fatalf("create token: want 200, got %d: %s", resp3.StatusCode, b)
	}
	var tokResp map[string]string
	json.NewDecoder(resp3.Body).Decode(&tokResp)
	tokenStr := tokResp["token"]
	claimURL := tokResp["claim_url"]
	if tokenStr == "" {
		t.Fatal("token is empty")
	}
	t.Logf("✓ Token: %s...", claimURL[:50])

	// ── 4. Claim page ──────────────────────────────────────────────────────
	resp4, err := http.Get(ts.URL + "/claim/" + tokenStr)
	if err != nil {
		t.Fatal(err)
	}
	if resp4.StatusCode != 200 {
		b, _ := io.ReadAll(resp4.Body)
		t.Fatalf("claim page: want 200, got %d: %s", resp4.StatusCode, b)
	}
	body4, _ := io.ReadAll(resp4.Body)
	if !bytes.Contains(body4, []byte("martin-laptop")) {
		t.Error("claim page missing peer name")
	}
	t.Logf("✓ Claim stránka obsahuje jméno peera")

	// ── 5. GET claim page must NOT burn the token nor expose the key ──────
	if bytes.Contains(body4, []byte("PrivateKey")) || bytes.Contains(body4, []byte("data:image/png")) {
		t.Error("GET claim page must not contain the config or QR code")
	}
	if st, _, _ := tokens.Get(tokenStr); st.Used {
		t.Error("GET claim page must not burn the token")
	}
	resp5, _ := http.Get(ts.URL + "/claim/" + tokenStr + "/qr.png")
	if resp5.StatusCode == http.StatusOK {
		t.Error("qr.png endpoint must not serve the config anymore")
	}

	// ── 6. Download config (marks token used) ─────────────────────────────
	req6, _ := http.NewRequest("GET", ts.URL+"/claim/"+tokenStr+"/download", nil)
	resp6, err := http.DefaultClient.Do(req6)
	if err != nil {
		t.Fatal(err)
	}
	if resp6.StatusCode != 200 {
		b, _ := io.ReadAll(resp6.Body)
		t.Fatalf("download: want 200, got %d: %s", resp6.StatusCode, b)
	}
	conf, _ := io.ReadAll(resp6.Body)
	if !bytes.Contains(conf, []byte("[Interface]")) || !bytes.Contains(conf, []byte("[Peer]")) {
		t.Error("downloaded file doesn't look like WireGuard config")
	}
	if !bytes.Contains(conf, []byte("10.10.0.2/32")) {
		t.Errorf("config missing peer IP: %s", conf)
	}
	t.Logf("✓ Konfigurace stažena (%d bytes):\n%s", len(conf), conf)

	// ── 7. Second download must fail ──────────────────────────────────────
	req7, _ := http.NewRequest("GET", ts.URL+"/claim/"+tokenStr+"/download", nil)
	resp7, _ := http.DefaultClient.Do(req7)
	if resp7.StatusCode != http.StatusGone {
		t.Errorf("second download: want 410 Gone, got %d", resp7.StatusCode)
	}
	t.Logf("✓ Druhý pokus odmítnut (410 Gone)")

	// Verify token marked used in store
	stored, ok, _ := tokens.Get(tokenStr)
	if !ok || !stored.Used {
		t.Error("token not marked as used in store")
	}
	t.Logf("✓ Token v store: used=true")

	// ── 8. Disable peer ────────────────────────────────────────────────────
	req8, _ := http.NewRequest("POST",
		fmt.Sprintf("%s/api/v1/interfaces/wg0/peers/%s/disable", ts.URL, peer.ID), nil)
	req8.Header.Set("Authorization", "Bearer "+testAPIKey)
	resp8, _ := http.DefaultClient.Do(req8)
	if resp8.StatusCode != 200 {
		b, _ := io.ReadAll(resp8.Body)
		t.Errorf("disable: want 200, got %d: %s", resp8.StatusCode, b)
	}
	t.Logf("✓ Peer zakázán")

	// ── 9. Delete peer ─────────────────────────────────────────────────────
	req9, _ := http.NewRequest("DELETE",
		fmt.Sprintf("%s/api/v1/interfaces/wg0/peers/%s", ts.URL, peer.ID), nil)
	req9.Header.Set("Authorization", "Bearer "+testAPIKey)
	resp9, _ := http.DefaultClient.Do(req9)
	if resp9.StatusCode != 204 {
		b, _ := io.ReadAll(resp9.Body)
		t.Errorf("delete: want 204, got %d: %s", resp9.StatusCode, b)
	}
	t.Logf("✓ Peer smazán")
}

func TestAuthRequired(t *testing.T) {
	ts, _, _, _ := setupTestServer(t)

	resp1, _ := http.Get(ts.URL + "/api/v1/interfaces")
	if resp1.StatusCode != 401 {
		t.Errorf("no auth: want 401, got %d", resp1.StatusCode)
	}

	req2, _ := http.NewRequest("GET", ts.URL+"/api/v1/interfaces", nil)
	req2.Header.Set("Authorization", "Bearer wrong-key")
	resp2, _ := http.DefaultClient.Do(req2)
	if resp2.StatusCode != 401 {
		t.Errorf("wrong key: want 401, got %d", resp2.StatusCode)
	}
	t.Logf("✓ Neplatný klíč správně odmítnut (401)")
}

func TestAddSecondPeerGetsNextIP(t *testing.T) {
	ts, _, _, _ := setupTestServer(t)

	add := func(name string) model.Peer {
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/interfaces/wg0/peers",
			bytes.NewBufferString(fmt.Sprintf(`{"name":%q}`, name)))
		req.Header.Set("Authorization", "Bearer "+testAPIKey)
		req.Header.Set("Content-Type", "application/json")
		resp, _ := http.DefaultClient.Do(req)
		var p model.Peer
		json.NewDecoder(resp.Body).Decode(&p)
		return p
	}

	p1 := add("alice")
	p2 := add("bob")

	if p1.AllowedIPs != "10.10.0.2/32" {
		t.Errorf("alice: want 10.10.0.2/32, got %s", p1.AllowedIPs)
	}
	if p2.AllowedIPs != "10.10.0.3/32" {
		t.Errorf("bob: want 10.10.0.3/32, got %s", p2.AllowedIPs)
	}
	t.Logf("✓ Alice=%s Bob=%s", p1.AllowedIPs, p2.AllowedIPs)
}
