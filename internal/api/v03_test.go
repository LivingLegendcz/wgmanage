package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/audit"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func clientKey(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.String(), k.PublicKey().String()
}

// newAuditedEnv is newEnv with an audit log in a separate directory.
func newAuditedEnv(t *testing.T) (*env, *audit.Log) {
	t.Helper()
	l, _ := audit.New(t.TempDir(), testMaster)
	return newEnv(t, func(o *api.Options) { o.Audit = l }), l
}

// ── Client-side key generation ───────────────────────────────────────────

func TestClientKeyClaim(t *testing.T) {
	e, _ := newAuditedEnv(t)
	p := e.addPeer(t, `{"name":"alice"}`)
	oldSecret, _ := e.secrets.Get(p.ID)
	tok := e.newToken(t, p.ID)["token"]

	// The claim page offers browser-side key generation.
	resp, b := e.do(t, "GET", "/claim/"+tok, "")
	if resp.StatusCode != 200 || !strings.Contains(string(b), "/claim/"+tok+"/pubkey") {
		t.Fatalf("claim page: %d, missing pubkey endpoint", resp.StatusCode)
	}

	_, pub := clientKey(t)
	resp, b = e.do(t, "POST", "/claim/"+tok+"/pubkey", `{"public_key":"`+pub+`"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("claim pubkey: %d %s", resp.StatusCode, b)
	}
	var out struct {
		Config   string `json:"config"`
		FileName string `json:"file_name"`
	}
	json.Unmarshal(b, &out)
	if !strings.Contains(out.Config, "PrivateKey = "+api.ClientPrivateKeyPlaceholder) {
		t.Fatalf("config must contain the placeholder, got:\n%s", out.Config)
	}
	if out.FileName != "wg0-alice.conf" {
		t.Errorf("file name %q", out.FileName)
	}

	// The server now holds no private key, a fresh PSK, and the client's
	// public key — also in the kernel.
	sec, err := e.secrets.Get(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sec.PrivateKey != "" {
		t.Error("server still holds a private key after client claim")
	}
	if sec.PresharedKey == "" || sec.PresharedKey == oldSecret.PresharedKey {
		t.Error("preshared key must be replaced")
	}
	if !strings.Contains(out.Config, "PresharedKey = "+sec.PresharedKey) {
		t.Error("config does not carry the new PSK")
	}
	pf, _ := e.peers.Load()
	got := pf.Interfaces["wg0"].Peers[0]
	if got.PublicKey != pub || got.KeyOrigin != model.KeyOriginClient {
		t.Errorf("peer not updated: %+v", got)
	}
	if !e.mgr.has(pub) || e.mgr.has(p.PublicKey) {
		t.Error("kernel peers not swapped")
	}

	// One-time.
	resp, _ = e.do(t, "POST", "/claim/"+tok+"/pubkey", `{"public_key":"`+pub+`"}`)
	if resp.StatusCode != http.StatusGone {
		t.Errorf("second claim: want 410, got %d", resp.StatusCode)
	}

	// The server can no longer render the config itself: only a template
	// without the private key.
	resp, b = e.do(t, "GET", "/api/v1/interfaces/wg0/peers/"+p.ID+"/config", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), wg.TemplatePrivateKey) {
		t.Errorf("server-side config for client-keyed peer: want template, got %d %s", resp.StatusCode, b)
	}

	// A new link still works (re-enrolment), and the page then offers only
	// the browser flow.
	tok2 := e.newToken(t, p.ID)["token"]
	_, b = e.do(t, "GET", "/claim/"+tok2, "")
	if strings.Contains(string(b), `method="post"`) {
		t.Error("server-side fallback offered although the server has no private key")
	}
}

func TestClientKeyClaimRejectsBadKeysWithoutBurning(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"alice"}`)
	other := e.addPeer(t, `{"name":"bob"}`)
	tok := e.newToken(t, p.ID)["token"]

	for _, body := range []string{
		`{"public_key":"not-base64"}`,
		`{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`, // all zero
		`{"public_key":"` + other.PublicKey + `"}`,                      // duplicate
		`garbage`,
	} {
		resp, b := e.do(t, "POST", "/claim/"+tok+"/pubkey", body)
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusConflict {
			t.Errorf("%s: want 400/409, got %d %s", body, resp.StatusCode, b)
		}
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
			t.Errorf("%s: error must be JSON for the claim page", body)
		}
	}
	// The link survived the rejected attempts.
	_, pub := clientKey(t)
	if resp, b := e.do(t, "POST", "/claim/"+tok+"/pubkey", `{"public_key":"`+pub+`"}`); resp.StatusCode != 200 {
		t.Fatalf("valid claim after rejected ones: %d %s", resp.StatusCode, b)
	}
}

func TestAddPeerWithOwnPublicKey(t *testing.T) {
	e := newEnv(t, nil)
	_, pub := clientKey(t)
	p := e.addPeer(t, `{"name":"byok","public_key":"`+pub+`"}`)
	if p.PublicKey != pub || p.KeyOrigin != model.KeyOriginClient {
		t.Fatalf("peer: %+v", p)
	}
	sec, err := e.secrets.Get(p.ID)
	if err != nil || sec.PrivateKey != "" || sec.PresharedKey == "" {
		t.Fatalf("secret: %+v %v", sec, err)
	}
	if !e.mgr.has(pub) {
		t.Error("peer not added to kernel")
	}
	resp, _ := e.do(t, "POST", "/api/v1/interfaces/wg0/peers", `{"name":"dup","public_key":"`+pub+`"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("duplicate key: want 409, got %d", resp.StatusCode)
	}
	resp, _ = e.do(t, "POST", "/api/v1/interfaces/wg0/peers", `{"name":"bad","public_key":"xyz"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid key: want 400, got %d", resp.StatusCode)
	}
}

// ── Audit log ────────────────────────────────────────────────────────────

func TestAuditLogRecordsChanges(t *testing.T) {
	e, l := newAuditedEnv(t)
	p := e.addPeer(t, `{"name":"alice"}`)
	e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"name":"alice2","notes":"x"}`)
	e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/disable", "")
	e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/enable", "")
	e.do(t, "GET", "/api/v1/interfaces/wg0/peers/"+p.ID+"/config", "")
	tok := e.newToken(t, p.ID)
	_, pub := clientKey(t)
	e.do(t, "POST", "/claim/"+tok["token"]+"/pubkey", `{"public_key":"`+pub+`"}`)
	e.do(t, "DELETE", "/api/v1/interfaces/wg0/peers/"+p.ID, "")
	e.do(t, "GET", "/api/v1/interfaces", "", "Authorization", "Bearer wrong")

	entries, err := l.Tail(100)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for i := len(entries) - 1; i >= 0; i-- {
		actions = append(actions, entries[i].Action+":"+entries[i].Outcome)
	}
	want := []string{"peer.create:ok", "peer.update:ok", "peer.disable:ok", "peer.enable:ok", "peer.config_export:ok",
		"token.create:ok", "claim.client_keys:ok", "peer.delete:ok", "auth.failed:denied"}
	if strings.Join(actions, " ") != strings.Join(want, " ") {
		t.Fatalf("actions:\n got  %v\n want %v", actions, want)
	}
	for _, en := range entries {
		if en.Action == "peer.create" && (en.PeerID != p.ID || en.PeerName != "alice" || en.Iface != "wg0") {
			t.Errorf("create entry: %+v", en)
		}
		if en.Action == "peer.delete" && en.PeerName != "alice2" {
			t.Errorf("delete entry must carry the name before deletion: %+v", en)
		}
		if strings.HasPrefix(en.Action, "claim.") && en.Actor != "claim-link" {
			t.Errorf("claim actor: %+v", en)
		}
	}

	// Nothing secret ends up in the log.
	raw, _ := os.ReadFile(l.Path())
	for _, secret := range []string{tok["token"], testAPIKey, "wrong", "PrivateKey"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("audit log contains secret %q", secret)
		}
	}

	// The API serves the log and the chain verifies.
	resp, b := e.do(t, "GET", "/api/v1/audit?limit=3", "")
	if resp.StatusCode != 200 {
		t.Fatalf("GET audit: %d", resp.StatusCode)
	}
	var out struct {
		Entries []audit.Entry      `json:"entries"`
		Verify  audit.VerifyResult `json:"verify"`
	}
	json.Unmarshal(b, &out)
	if len(out.Entries) != 3 || !out.Verify.OK || out.Verify.Entries != len(want) {
		t.Fatalf("audit API: %+v", out)
	}
}

// The claim entry is attributed to the link (by token id) and the peer.
func TestAuditClaimEntry(t *testing.T) {
	e, l := newAuditedEnv(t)
	p := e.addPeer(t, `{"name":"bob"}`)
	tok := e.newToken(t, p.ID)
	_, pub := clientKey(t)
	if resp, _ := e.do(t, "POST", "/claim/"+tok["token"]+"/pubkey", `{"public_key":"`+pub+`"}`); resp.StatusCode != 200 {
		t.Fatal("claim failed")
	}
	entries, _ := l.Tail(1)
	en := entries[0]
	if en.Action != "claim.client_keys" || en.Outcome != audit.OK || en.PeerName != "bob" || en.Actor != "claim-link" {
		t.Fatalf("claim entry: %+v", en)
	}
	if !strings.Contains(string(en.Details), tok["id"]) {
		t.Errorf("claim entry must reference the token id: %s", en.Details)
	}
}

// ── CSP ───────────────────────────────────────────────────────────────────

var inlineRe = regexp.MustCompile(`(?i)<script>|<style|\sstyle="|\son[a-z]+="|javascript:`)

func TestCSPWithoutUnsafeInline(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"alice"}`)
	tok := e.newToken(t, p.ID)["token"]

	for _, path := range []string{"/", "/claim/" + tok} {
		resp, b := e.do(t, "GET", path, "")
		csp := resp.Header.Get("Content-Security-Policy")
		if csp == "" || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
			t.Errorf("%s: CSP %q", path, csp)
		}
		if m := inlineRe.FindString(string(b)); m != "" {
			t.Errorf("%s: inline script/style %q is blocked by the CSP", path, m)
		}
	}
	resp, b := e.do(t, "POST", "/claim/"+tok, "")
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	if m := inlineRe.FindString(string(b)); m != "" {
		t.Errorf("claim result: inline %q", m)
	}
	for _, a := range []string{"/app.js", "/app.css", "/assets/claim.js", "/assets/claim.css", "/assets/qrcode.js"} {
		if resp, _ := e.do(t, "GET", a, ""); resp.StatusCode != 200 {
			t.Errorf("%s: %d", a, resp.StatusCode)
		}
	}
}

func TestPublicHandlerServesClaimAssets(t *testing.T) {
	e := newEnv(t, nil)
	srv := api.NewServer(api.Options{Peers: e.peers, Secrets: e.secrets, Tokens: e.tokens, Mgr: e.mgr, APIKey: testAPIKey, MasterSecret: testMaster})
	h := srv.PublicHandler()
	for path, want := range map[string]int{"/assets/claim.js": 200, "/assets/qrcode.js": 200, "/app.js": 404, "/": 404} {
		rec := newRecorder()
		h.ServeHTTP(rec, mustReq(t, "GET", path))
		if rec.Code != want {
			t.Errorf("public %s: want %d, got %d", path, want, rec.Code)
		}
	}
}

func newRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }

func mustReq(t *testing.T, method, path string) *http.Request {
	t.Helper()
	return httptest.NewRequest(method, path, nil)
}
