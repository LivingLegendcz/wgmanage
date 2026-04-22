package api_test

// Robot tests — simulate a real user/admin interacting with the full HTTP API.
// Tests the complete lifecycle: add peer → list → token → claim → download → disable → delete.
// Also validates that JSON field names match what the web UI JavaScript expects.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// robot is a thin HTTP client that talks to the test server.
type robot struct {
	t      *testing.T
	ts     *httptest.Server
	apiKey string
}

func newRobot(t *testing.T) *robot {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(dir+"/peers.yaml", []byte(`interfaces:
  wg0:
    name: wg0
    subnet: "10.10.0.0/24"
    listen_port: 51820
    endpoint: "vpn.example.com:51820"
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
	srv := api.NewServer(peers, secrets, tokens, mgr, recon, testAPIKey, nil, dir, testDomain, testMaster, config.SMTPConfig{}, config.ThreemaConfig{})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &robot{t: t, ts: ts, apiKey: testAPIKey}
}

func (r *robot) do(method, path string, body any) *http.Response {
	r.t.Helper()
	var bodyReader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, r.ts.URL+path, bodyReader)
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+r.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	return resp
}

func (r *robot) mustStatus(resp *http.Response, want int) {
	r.t.Helper()
	if resp.StatusCode != want {
		b, _ := io.ReadAll(resp.Body)
		r.t.Fatalf("%s %s: want %d, got %d: %s", resp.Request.Method, resp.Request.URL.Path, want, resp.StatusCode, b)
	}
}

func (r *robot) json(resp *http.Response) map[string]any {
	r.t.Helper()
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		r.t.Fatalf("decode json: %v", err)
	}
	return m
}

func (r *robot) jsonSlice(resp *http.Response) []map[string]any {
	r.t.Helper()
	var s []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		r.t.Fatalf("decode json slice: %v", err)
	}
	return s
}

// TestRobotJSONFieldNames verifies that JSON field names match what the web UI JavaScript expects.
// The JS uses: p.id, p.name, p.allowed_ips, p.enabled, p.online, p.last_handshake, p.rx_bytes, p.tx_bytes
func TestRobotJSONFieldNames(t *testing.T) {
	r := newRobot(t)

	// Add a peer
	addResp := r.do("POST", "/api/v1/interfaces/wg0/peers", map[string]any{"name": "alice"})
	r.mustStatus(addResp, 200)
	peer := r.json(addResp)

	// Verify add response has snake_case fields
	requiredAddFields := []string{"id", "name", "allowed_ips", "enabled", "created_at", "public_key"}
	for _, f := range requiredAddFields {
		if _, ok := peer[f]; !ok {
			t.Errorf("add peer response missing field %q (got keys: %v)", f, keys(peer))
		}
	}
	forbiddenFields := []string{"ID", "Name", "AllowedIPs", "Enabled", "CreatedAt", "PublicKey"}
	for _, f := range forbiddenFields {
		if _, ok := peer[f]; ok {
			t.Errorf("add peer response has CamelCase field %q — JS will see undefined", f)
		}
	}
	t.Logf("✓ Add peer: snake_case fields present: id=%v name=%v allowed_ips=%v", peer["id"], peer["name"], peer["allowed_ips"])

	// List peers — check fields the JS UI uses
	listResp := r.do("GET", "/api/v1/interfaces/wg0/peers", nil)
	r.mustStatus(listResp, 200)
	peers := r.jsonSlice(listResp)
	if len(peers) == 0 {
		t.Fatal("peer list is empty after add")
	}
	p := peers[0]
	jsFields := []string{"id", "name", "allowed_ips", "enabled", "online", "rx_bytes", "tx_bytes"}
	for _, f := range jsFields {
		if _, ok := p[f]; !ok {
			t.Errorf("peer list missing JS field %q (got: %v)", f, keys(p))
		}
	}
	// last_handshake should be absent (nil/omitempty) when peer never connected
	if _, ok := p["last_handshake"]; ok {
		val := fmt.Sprint(p["last_handshake"])
		// should not be zero time
		if strings.Contains(val, "0001") {
			t.Errorf("last_handshake contains zero time %q — should be omitted", val)
		}
	}
	t.Logf("✓ List peers: all JS fields present, no zero last_handshake")

	// Verify id is a non-empty string (used in onclick handlers)
	id, ok := p["id"].(string)
	if !ok || id == "" {
		t.Errorf("peer id is not a non-empty string: %v", p["id"])
	}
	name, ok := p["name"].(string)
	if !ok || name == "" {
		t.Errorf("peer name is not a non-empty string: %v", p["name"])
	}
	t.Logf("✓ id=%q name=%q — onclick handlers will work", id, name)
}

// TestRobotFullLifecycle tests the complete admin workflow end-to-end.
func TestRobotFullLifecycle(t *testing.T) {
	r := newRobot(t)

	t.Run("healthz", func(t *testing.T) {
		resp, _ := http.Get(r.ts.URL + "/healthz")
		if resp.StatusCode != 200 {
			t.Fatalf("healthz: %d", resp.StatusCode)
		}
	})

	t.Run("web UI accessible without auth", func(t *testing.T) {
		resp, _ := http.Get(r.ts.URL + "/")
		if resp.StatusCode != 200 {
			t.Fatalf("web UI: %d", resp.StatusCode)
		}
		body, _ := io.ReadAll(resp.Body)
		if !bytes.Contains(body, []byte("WireGuard")) {
			t.Error("web UI doesn't contain 'WireGuard'")
		}
	})

	t.Run("API requires auth", func(t *testing.T) {
		resp, _ := http.Get(r.ts.URL + "/api/v1/interfaces")
		if resp.StatusCode != 401 {
			t.Fatalf("want 401, got %d", resp.StatusCode)
		}
	})

	t.Run("interface list", func(t *testing.T) {
		resp := r.do("GET", "/api/v1/interfaces", nil)
		r.mustStatus(resp, 200)
		m := r.json(resp)
		if _, ok := m["wg0"]; !ok {
			t.Errorf("wg0 not in interfaces: %v", m)
		}
	})

	// Add two peers — verify IP auto-allocation
	var peerID, peerID2 string
	t.Run("add peer 1 (no expiry)", func(t *testing.T) {
		resp := r.do("POST", "/api/v1/interfaces/wg0/peers", map[string]any{
			"name":  "martin-laptop",
			"notes": "robot test",
		})
		r.mustStatus(resp, 200)
		p := r.json(resp)
		peerID = p["id"].(string)
		if p["allowed_ips"] != "10.10.0.2/32" {
			t.Errorf("expected 10.10.0.2/32, got %v", p["allowed_ips"])
		}
		if p["expires_at"] != nil {
			t.Errorf("expires_at should be nil for unlimited peer, got %v", p["expires_at"])
		}
		t.Logf("✓ peer 1: id=%s ip=%s expires_at=%v", peerID, p["allowed_ips"], p["expires_at"])
	})

	t.Run("add peer 2 (with expiry)", func(t *testing.T) {
		exp := time.Now().Add(24 * time.Hour).Format(time.RFC3339)
		resp := r.do("POST", "/api/v1/interfaces/wg0/peers", map[string]any{
			"name":       "alice-phone",
			"expires_at": exp,
		})
		r.mustStatus(resp, 200)
		p := r.json(resp)
		peerID2 = p["id"].(string)
		if p["allowed_ips"] != "10.10.0.3/32" {
			t.Errorf("expected 10.10.0.3/32, got %v", p["allowed_ips"])
		}
		if p["expires_at"] == nil {
			t.Error("expires_at should be set")
		}
		t.Logf("✓ peer 2: id=%s ip=%s expires_at=%v", peerID2, p["allowed_ips"], p["expires_at"])
	})

	t.Run("invalid name rejected", func(t *testing.T) {
		cases := []string{"", strings.Repeat("a", 65), "bad<name>", "hack; rm -rf"}
		for _, name := range cases {
			resp := r.do("POST", "/api/v1/interfaces/wg0/peers", map[string]any{"name": name})
			if resp.StatusCode != 400 {
				t.Errorf("name %q: want 400, got %d", name, resp.StatusCode)
			}
		}
		t.Log("✓ invalid names rejected")
	})

	t.Run("list peers shows both", func(t *testing.T) {
		resp := r.do("GET", "/api/v1/interfaces/wg0/peers", nil)
		r.mustStatus(resp, 200)
		peers := r.jsonSlice(resp)
		if len(peers) != 2 {
			t.Fatalf("expected 2 peers, got %d", len(peers))
		}
		t.Logf("✓ %d peers in list", len(peers))
	})

	t.Run("get peer by id", func(t *testing.T) {
		resp := r.do("GET", "/api/v1/interfaces/wg0/peers/"+peerID, nil)
		r.mustStatus(resp, 200)
		p := r.json(resp)
		if p["id"] != peerID {
			t.Errorf("wrong peer id: %v", p["id"])
		}
	})

	// Token + claim flow
	var tokenStr string
	t.Run("generate claim token", func(t *testing.T) {
		resp := r.do("POST", "/api/v1/interfaces/wg0/peers/"+peerID+"/tokens",
			map[string]any{"delivery": "link", "ttl_hours": 1})
		r.mustStatus(resp, 200)
		m := r.json(resp)
		tokenStr = m["token"].(string)
		claimURL := m["claim_url"].(string)
		if !strings.Contains(claimURL, "/claim/") {
			t.Errorf("claim_url looks wrong: %s", claimURL)
		}
		t.Logf("✓ token=%s...", tokenStr[:16])
	})

	t.Run("claim page renders", func(t *testing.T) {
		resp, _ := http.Get(r.ts.URL + "/claim/" + tokenStr)
		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("claim page: %d: %s", resp.StatusCode, b)
		}
		body, _ := io.ReadAll(resp.Body)
		if !bytes.Contains(body, []byte("martin-laptop")) {
			t.Error("claim page missing peer name")
		}
		if !bytes.Contains(body, []byte("/download")) {
			t.Error("claim page missing download button")
		}
		t.Log("✓ claim page renders with peer name and download button")
	})

	t.Run("QR code PNG generated", func(t *testing.T) {
		resp, _ := http.Get(r.ts.URL + "/claim/" + tokenStr + "/qr.png")
		if resp.StatusCode != 200 {
			t.Fatalf("qr.png: %d", resp.StatusCode)
		}
		if resp.Header.Get("Content-Type") != "image/png" {
			t.Errorf("want image/png, got %s", resp.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(resp.Body)
		// PNG magic bytes
		if !bytes.HasPrefix(body, []byte{0x89, 'P', 'N', 'G'}) {
			t.Error("response is not a PNG")
		}
		t.Logf("✓ QR PNG: %d bytes", len(body))
	})

	t.Run("download config (uses token)", func(t *testing.T) {
		req, _ := http.NewRequest("GET", r.ts.URL+"/claim/"+tokenStr+"/download", nil)
		resp, _ := http.DefaultClient.Do(req)
		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("download: %d: %s", resp.StatusCode, b)
		}
		conf, _ := io.ReadAll(resp.Body)
		// Validate WireGuard config structure
		if !bytes.Contains(conf, []byte("[Interface]")) {
			t.Error("config missing [Interface]")
		}
		if !bytes.Contains(conf, []byte("[Peer]")) {
			t.Error("config missing [Peer]")
		}
		if !bytes.Contains(conf, []byte("PrivateKey")) {
			t.Error("config missing PrivateKey")
		}
		if !bytes.Contains(conf, []byte("10.10.0.2/32")) {
			t.Error("config missing peer IP")
		}
		if !bytes.Contains(conf, []byte("vpn.example.com:51820")) {
			t.Error("config missing endpoint")
		}
		if !bytes.Contains(conf, []byte("1.1.1.1")) {
			t.Error("config missing DNS")
		}
		cd := resp.Header.Get("Content-Disposition")
		if !strings.Contains(cd, "martin-laptop.conf") {
			t.Errorf("wrong Content-Disposition: %s", cd)
		}
		t.Logf("✓ config downloaded (%d bytes), proper filename in Content-Disposition", len(conf))
	})

	t.Run("second download rejected (token burned)", func(t *testing.T) {
		req, _ := http.NewRequest("GET", r.ts.URL+"/claim/"+tokenStr+"/download", nil)
		resp, _ := http.DefaultClient.Do(req)
		if resp.StatusCode != http.StatusGone {
			t.Errorf("want 410 Gone, got %d", resp.StatusCode)
		}
		t.Log("✓ second download correctly rejected with 410 Gone")
	})

	t.Run("disable peer", func(t *testing.T) {
		resp := r.do("POST", "/api/v1/interfaces/wg0/peers/"+peerID+"/disable", nil)
		r.mustStatus(resp, 200)
		// Verify in list
		listResp := r.do("GET", "/api/v1/interfaces/wg0/peers", nil)
		peers := r.jsonSlice(listResp)
		for _, p := range peers {
			if p["id"] == peerID {
				if p["enabled"].(bool) {
					t.Error("peer should be disabled")
				}
			}
		}
		t.Log("✓ peer disabled")
	})

	t.Run("enable peer", func(t *testing.T) {
		resp := r.do("POST", "/api/v1/interfaces/wg0/peers/"+peerID+"/enable", nil)
		r.mustStatus(resp, 200)
		t.Log("✓ peer enabled")
	})

	t.Run("patch peer notes", func(t *testing.T) {
		notes := "updated by robot test"
		resp := r.do("PATCH", "/api/v1/interfaces/wg0/peers/"+peerID, map[string]any{"notes": notes})
		r.mustStatus(resp, 200)
		p := r.json(resp)
		if p["notes"] != notes {
			t.Errorf("notes not updated: %v", p["notes"])
		}
		t.Log("✓ peer notes updated")
	})

	t.Run("delete peer 1", func(t *testing.T) {
		resp := r.do("DELETE", "/api/v1/interfaces/wg0/peers/"+peerID, nil)
		r.mustStatus(resp, 204)
		// Verify gone from list
		listResp := r.do("GET", "/api/v1/interfaces/wg0/peers", nil)
		peers := r.jsonSlice(listResp)
		for _, p := range peers {
			if p["id"] == peerID {
				t.Error("deleted peer still in list")
			}
		}
		if len(peers) != 1 {
			t.Errorf("expected 1 peer after delete, got %d", len(peers))
		}
		t.Log("✓ peer deleted, list has 1 remaining peer")
	})

	t.Run("delete peer 2", func(t *testing.T) {
		resp := r.do("DELETE", "/api/v1/interfaces/wg0/peers/"+peerID2, nil)
		r.mustStatus(resp, 204)
		listResp := r.do("GET", "/api/v1/interfaces/wg0/peers", nil)
		peers := r.jsonSlice(listResp)
		if len(peers) != 0 {
			t.Errorf("expected 0 peers, got %d", len(peers))
		}
		t.Log("✓ all peers deleted")
	})

	t.Run("nonexistent peer returns 404", func(t *testing.T) {
		resp := r.do("GET", "/api/v1/interfaces/wg0/peers/does-not-exist", nil)
		if resp.StatusCode != 404 {
			t.Errorf("want 404, got %d", resp.StatusCode)
		}
	})

	t.Run("backup endpoint returns zip", func(t *testing.T) {
		resp := r.do("GET", "/api/v1/backup", nil)
		r.mustStatus(resp, 200)
		if ct := resp.Header.Get("Content-Type"); ct != "application/zip" {
			t.Errorf("want application/zip, got %s", ct)
		}
		body, _ := io.ReadAll(resp.Body)
		// ZIP magic bytes: PK
		if !bytes.HasPrefix(body, []byte{'P', 'K'}) {
			t.Error("backup response is not a ZIP")
		}
		t.Logf("✓ backup ZIP: %d bytes", len(body))
	})
}

// TestRobotConcurrentAddNoDuplicateIPs verifies that concurrent peer additions
// never result in duplicate IP addresses (tests the sync.Mutex fix).
func TestRobotConcurrentAddNoDuplicateIPs(t *testing.T) {
	r := newRobot(t)

	const n = 10
	type result struct {
		ip  string
		err error
	}
	results := make(chan result, n)

	for i := 0; i < n; i++ {
		go func(i int) {
			resp := r.do("POST", "/api/v1/interfaces/wg0/peers", map[string]any{
				"name": fmt.Sprintf("concurrent-peer-%d", i),
			})
			if resp.StatusCode != 200 {
				b, _ := io.ReadAll(resp.Body)
				results <- result{err: fmt.Errorf("status %d: %s", resp.StatusCode, b)}
				return
			}
			var p map[string]any
			json.NewDecoder(resp.Body).Decode(&p)
			results <- result{ip: p["allowed_ips"].(string)}
		}(i)
	}

	ips := make(map[string]int)
	for i := 0; i < n; i++ {
		res := <-results
		if res.err != nil {
			t.Errorf("concurrent add error: %v", res.err)
			continue
		}
		ips[res.ip]++
	}

	for ip, count := range ips {
		if count > 1 {
			t.Errorf("IP %s allocated %d times — race condition!", ip, count)
		}
	}
	if len(ips) != n {
		t.Errorf("expected %d unique IPs, got %d", n, len(ips))
	}
	t.Logf("✓ %d concurrent adds → %d unique IPs, no collisions", n, len(ips))
}

// TestRobotTokenHMAC verifies that forged/corrupted tokens are rejected.
func TestRobotTokenHMAC(t *testing.T) {
	r := newRobot(t)

	// Add peer and get a real token
	addResp := r.do("POST", "/api/v1/interfaces/wg0/peers", map[string]any{"name": "hmac-test"})
	r.mustStatus(addResp, 200)
	p := r.json(addResp)
	peerID := p["id"].(string)

	tokResp := r.do("POST", "/api/v1/interfaces/wg0/peers/"+peerID+"/tokens",
		map[string]any{"delivery": "link", "ttl_hours": 1})
	r.mustStatus(tokResp, 200)
	m := r.json(tokResp)
	realToken := m["token"].(string)

	// Garbage token → 410 (not found in store)
	resp1, _ := http.Get(r.ts.URL + "/claim/notavalidtoken")
	if resp1.StatusCode != http.StatusGone {
		t.Errorf("garbage token: want 410, got %d", resp1.StatusCode)
	}

	// Truncated real token → 410
	resp2, _ := http.Get(r.ts.URL + "/claim/" + realToken[:10])
	if resp2.StatusCode != http.StatusGone {
		t.Errorf("truncated token: want 410, got %d", resp2.StatusCode)
	}

	// Real token → 200
	resp3, _ := http.Get(r.ts.URL + "/claim/" + realToken)
	if resp3.StatusCode != 200 {
		t.Errorf("real token: want 200, got %d", resp3.StatusCode)
	}

	t.Log("✓ garbage/truncated tokens rejected, real token accepted")
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
