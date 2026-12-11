package api_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

type env struct {
	ts      *httptest.Server
	dir     string
	peers   *store.PeerStore
	secrets *store.SecretStore
	tokens  *store.TokenStore
	mgr     *mockManager
}

func newEnv(t *testing.T, mutate func(*api.Options)) *env {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "peers.yaml"), []byte(`interfaces:
  wg0:
    name: wg0
    subnet: "10.10.0.0/24"
    listen_port: 51820
    endpoint: "vpn.test.example.com:51820"
    dns: "1.1.1.1"
    server_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    peers: []
`), 0644)
	e := &env{dir: dir, peers: store.NewPeerStore(dir), tokens: store.NewTokenStore(dir),
		mgr: &mockManager{addedPeers: map[string]wg.PeerConfig{}}}
	var err error
	if e.secrets, err = store.NewSecretStore(dir, testMaster); err != nil {
		t.Fatal(err)
	}
	o := api.Options{
		Peers: e.peers, Secrets: e.secrets, Tokens: e.tokens, Mgr: e.mgr,
		Recon:  wg.NewReconciler(e.mgr, e.peers, e.secrets, dir),
		APIKey: testAPIKey, MasterSecret: testMaster, PublicBaseURL: "https://" + testDomain,
	}
	if mutate != nil {
		mutate(&o)
	}
	e.ts = httptest.NewServer(api.NewServer(o).Handler())
	t.Cleanup(e.ts.Close)
	return e
}

func (e *env) do(t *testing.T, method, path, body string, hdr ...string) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+testAPIKey)
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (e *env) addPeer(t *testing.T, body string) model.Peer {
	t.Helper()
	resp, b := e.do(t, "POST", "/api/v1/interfaces/wg0/peers", body)
	if resp.StatusCode != 200 {
		t.Fatalf("add peer: %d %s", resp.StatusCode, b)
	}
	var p model.Peer
	json.Unmarshal(b, &p)
	return p
}

func (e *env) newToken(t *testing.T, peerID string) map[string]string {
	t.Helper()
	resp, b := e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+peerID+"/tokens", `{}`)
	if resp.StatusCode != 200 {
		t.Fatalf("create token: %d %s", resp.StatusCode, b)
	}
	m := map[string]string{}
	json.Unmarshal(b, &m)
	return m
}

// Finding 1: an empty api_key must never authenticate.
func TestEmptyAPIKeyNeverAuthenticates(t *testing.T) {
	e := newEnv(t, func(o *api.Options) { o.APIKey = "" })
	for _, h := range []string{"Bearer ", "Bearer", ""} {
		req, _ := http.NewRequest("GET", e.ts.URL+"/api/v1/interfaces", nil)
		if h != "" {
			req.Header.Set("Authorization", h)
		}
		resp, _ := http.DefaultClient.Do(req)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("Authorization %q with empty api_key: want 401, got %d", h, resp.StatusCode)
		}
	}
}

// Finding 2: X-Forwarded-For must not bypass the admin allowlist.
func TestXForwardedForDoesNotBypassAllowlist(t *testing.T) {
	e := newEnv(t, func(o *api.Options) { o.AdminCIDRs = []string{"10.10.0.0/24"} })
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP"} {
		resp, _ := e.do(t, "GET", "/api/v1/interfaces", "", h, "10.10.0.2")
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s spoofing: want 403, got %d", h, resp.StatusCode)
		}
	}
}

// Finding 3: the claim link hands out the config exactly once.
func TestClaimLinkIsOneTime(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"alice"}`)
	tok := e.newToken(t, p.ID)["token"]

	// GET (e.g. link preview bots) can be repeated and reveals nothing.
	for i := 0; i < 3; i++ {
		resp, b := e.do(t, "GET", "/claim/"+tok, "")
		if resp.StatusCode != 200 {
			t.Fatalf("GET claim page #%d: %d", i, resp.StatusCode)
		}
		if bytes.Contains(b, []byte("PrivateKey")) || bytes.Contains(b, []byte("data:image/png")) {
			t.Fatal("GET claim page leaks the config")
		}
	}

	resp, b := e.do(t, "POST", "/claim/"+tok, "")
	if resp.StatusCode != 200 {
		t.Fatalf("POST claim: %d %s", resp.StatusCode, b)
	}
	if !bytes.Contains(b, []byte("data:image/png;base64,")) || !bytes.Contains(b, []byte("PrivateKey")) {
		t.Fatal("confirmation response must contain the QR code and the config")
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}

	for _, req := range [][2]string{{"POST", "/claim/" + tok}, {"GET", "/claim/" + tok}, {"GET", "/claim/" + tok + "/download"}} {
		resp, _ := e.do(t, req[0], req[1], "")
		if resp.StatusCode != http.StatusGone {
			t.Errorf("%s %s after claim: want 410, got %d", req[0], req[1], resp.StatusCode)
		}
	}
}

// Finding 6: tokens are stored only as hashes and never listed.
func TestTokensNotStoredOrListedInPlaintext(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"bob"}`)
	m := e.newToken(t, p.ID)
	tok, id := m["token"], m["id"]
	if id == "" || strings.HasPrefix(tok, id) {
		t.Fatalf("token id must be random and not a token prefix: id=%q", id)
	}

	raw, _ := os.ReadFile(filepath.Join(e.dir, "tokens.yaml"))
	if bytes.Contains(raw, []byte(tok)) {
		t.Fatal("tokens.yaml contains the plaintext token")
	}
	_, b := e.do(t, "GET", "/api/v1/interfaces/wg0/peers/"+p.ID+"/tokens", "")
	if bytes.Contains(b, []byte(tok)) {
		t.Fatal("token list contains the plaintext token")
	}

	resp, _ := e.do(t, "DELETE", "/api/v1/tokens/"+id, "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke by id: %d", resp.StatusCode)
	}
	resp, _ = e.do(t, "GET", "/claim/"+tok, "")
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("revoked token: want 410, got %d", resp.StatusCode)
	}

	// Backup must not include tokens.yaml.
	resp, b = e.do(t, "GET", "/api/v1/backup", "")
	if resp.StatusCode != 200 {
		t.Fatalf("backup: %d", resp.StatusCode)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name == "tokens.yaml" {
			t.Fatal("backup contains tokens.yaml")
		}
	}
}

func TestTokenTTLBounds(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"carol"}`)
	for _, ttl := range []int{-5, 100000} {
		resp, _ := e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/tokens", fmt.Sprintf(`{"ttl_hours":%d}`, ttl))
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("ttl_hours=%d: want 400, got %d", ttl, resp.StatusCode)
		}
	}
}

// Finding 5: values written into WireGuard configs must not inject lines,
// interface names must not escape the config directory.
func TestAddInterfaceRejectsInjection(t *testing.T) {
	e := newEnv(t, nil)
	cases := map[string]string{
		"dns newline":      `{"name":"wg1","subnet":"10.20.0.0/24","endpoint":"vpn.example.com:51820","dns":"1.1.1.1\nPostUp = touch /tmp/pwn"}`,
		"endpoint newline": `{"name":"wg1","subnet":"10.20.0.0/24","endpoint":"vpn.example.com\nPostUp = id:51820"}`,
		"path traversal":   `{"name":"../../tmp/x","subnet":"10.20.0.0/24","endpoint":"vpn.example.com:51820"}`,
		"huge subnet":      `{"name":"wg1","subnet":"10.0.0.0/8","endpoint":"vpn.example.com:51820"}`,
		"bad listen port":  `{"name":"wg1","subnet":"10.20.0.0/24","endpoint":"vpn.example.com:51820","listen_port":70000}`,
	}
	for name, body := range cases {
		resp, b := e.do(t, "POST", "/api/v1/interfaces", body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d %s", name, resp.StatusCode, b)
		}
	}
	resp, b := e.do(t, "POST", "/api/v1/interfaces", `{"name":"wg1","subnet":"10.20.0.0/24","listen_port":51821,"endpoint":"203.0.113.1:51820","dns":"1.1.1.1, 9.9.9.9"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("valid interface: %d %s", resp.StatusCode, b)
	}
}

// POST /interfaces for an existing interface must not replace the server key.
func TestAddExistingInterfaceKeepsServerKey(t *testing.T) {
	e := newEnv(t, nil)
	orig := &model.Secret{PrivateKey: "cGxhY2Vob2xkZXIta2V5LXBsYWNlaG9sZGVyLWtleS0="}
	if err := e.secrets.Set("server-wg0", orig); err != nil {
		t.Fatal(err)
	}
	resp, _ := e.do(t, "POST", "/api/v1/interfaces", `{"name":"wg0","subnet":"10.10.0.0/24","endpoint":"vpn.example.com:51820"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("want 409, got %d", resp.StatusCode)
	}
	got, _ := e.secrets.Get("server-wg0")
	if got.PrivateKey != orig.PrivateKey {
		t.Fatal("server private key was overwritten")
	}

	// An existing <name>.conf (running interface not yet imported) is refused too.
	os.WriteFile(filepath.Join(e.dir, "wg7.conf"), []byte("[Interface]\n"), 0600)
	resp, _ = e.do(t, "POST", "/api/v1/interfaces", `{"name":"wg7","subnet":"10.30.0.0/24","endpoint":"vpn.example.com:51820"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("existing conf file: want 409, got %d", resp.StatusCode)
	}
}

// Finding 8: PATCH without expires_at keeps the expiry; explicit null clears it.
func TestPatchExpirySemantics(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"dave","expires_at":"2030-01-01T00:00:00Z"}`)

	_, b := e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"name":"dave2"}`)
	var got model.Peer
	json.Unmarshal(b, &got)
	if got.Name != "dave2" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("PATCH without expires_at changed expiry: %+v", got)
	}

	_, b = e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"expires_at":"2031-05-05T00:00:00Z"}`)
	got = model.Peer{}
	json.Unmarshal(b, &got)
	if got.ExpiresAt == nil || got.ExpiresAt.Year() != 2031 {
		t.Fatalf("PATCH with timestamp did not set expiry: %+v", got)
	}

	_, b = e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"expires_at":null}`)
	got = model.Peer{}
	json.Unmarshal(b, &got)
	if got.ExpiresAt != nil {
		t.Fatalf("PATCH with null did not clear expiry: %+v", got)
	}

	resp, _ := e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"name":"bad\nname"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid name: want 400, got %d", resp.StatusCode)
	}
	resp, _ = e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/nope", `{"name":"x"}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown peer: want 404, got %d", resp.StatusCode)
	}
}

func TestRotateKeys(t *testing.T) {
	e := newEnv(t, nil)

	resp, _ := e.do(t, "POST", "/api/v1/interfaces/wg0/peers/does-not-exist/rotate-keys", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown peer: want 404, got %d", resp.StatusCode)
	}
	if _, err := e.secrets.Get("does-not-exist"); err == nil {
		t.Fatal("rotate-keys for unknown peer left an orphaned secret")
	}

	p := e.addPeer(t, `{"name":"erin"}`)
	e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/disable", "")
	resp, b := e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/rotate-keys", "")
	if resp.StatusCode != 200 {
		t.Fatalf("rotate: %d %s", resp.StatusCode, b)
	}
	var r map[string]string
	json.Unmarshal(b, &r)
	if e.mgr.has(r["public_key"]) {
		t.Fatal("rotating a disabled peer must not add it to the kernel")
	}
}

func TestAddPeerUnknownInterfaceIs404(t *testing.T) {
	e := newEnv(t, nil)
	resp, _ := e.do(t, "POST", "/api/v1/interfaces/nope/peers", `{"name":"x"}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("want 404, got %d", resp.StatusCode)
	}
}

func TestConfigFileNameUsesInterface(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"frank"}`)
	resp, _ := e.do(t, "GET", "/api/v1/interfaces/wg0/peers/"+p.ID+"/config", "")
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, `"wg0-frank.conf"`) {
		t.Fatalf("Content-Disposition = %q", cd)
	}
}

// Finding 9: request bodies are limited.
func TestRequestBodyLimit(t *testing.T) {
	e := newEnv(t, nil)
	big := `{"name":"x","notes":"` + strings.Repeat("a", 200<<10) + `"}`
	resp, _ := e.do(t, "POST", "/api/v1/interfaces/wg0/peers", big)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized body: want 400, got %d", resp.StatusCode)
	}
}

// Public listener serves claim pages but not the admin API or UI.
func TestPublicHandlerServesOnlyClaims(t *testing.T) {
	e := newEnv(t, nil)
	srv := api.NewServer(api.Options{Peers: e.peers, Secrets: e.secrets, Tokens: e.tokens, Mgr: e.mgr,
		Recon: wg.NewReconciler(e.mgr, e.peers, e.secrets, e.dir), APIKey: testAPIKey, MasterSecret: testMaster})
	pub := httptest.NewServer(srv.PublicHandler())
	defer pub.Close()

	p := e.addPeer(t, `{"name":"gina"}`)
	tok := e.newToken(t, p.ID)["token"]

	resp, _ := http.Get(pub.URL + "/claim/" + tok)
	if resp.StatusCode != 200 {
		t.Fatalf("public claim page: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", pub.URL+"/api/v1/interfaces", nil)
	req.Header.Set("Authorization", "Bearer "+testAPIKey)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("admin API on public listener: want 404, got %d", resp.StatusCode)
	}
}

func TestPublicBaseURL(t *testing.T) {
	cases := []struct {
		host, listen string
		tls          bool
		want         string
	}{
		{"vpn.example.com", "10.10.0.1:443", true, "https://vpn.example.com"},
		{"203.0.113.5", ":8443", true, "https://203.0.113.5:8443"},
		{"2001:db8::1", ":443", true, "https://[2001:db8::1]"},
		{"203.0.113.5", ":8080", false, "http://203.0.113.5:8080"},
		{"", ":443", true, ""},
	}
	for _, c := range cases {
		if got := api.PublicBaseURL(c.host, c.listen, c.tls); got != c.want {
			t.Errorf("PublicBaseURL(%q,%q,%v) = %q, want %q", c.host, c.listen, c.tls, got, c.want)
		}
	}
}
