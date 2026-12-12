package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/audit"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// A link must not work again after its peer expired and was then given a
// new expiry.
func TestExpiredPeerLinksDoNotComeBack(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"carol"}`)
	tok := e.newToken(t, p.ID)["token"]

	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if resp, b := e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"expires_at":"`+past+`"}`); resp.StatusCode != 200 {
		t.Fatalf("expire: %d %s", resp.StatusCode, b)
	}
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	if resp, b := e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"expires_at":"`+future+`"}`); resp.StatusCode != 200 {
		t.Fatalf("reactivate: %d %s", resp.StatusCode, b)
	}
	if resp, _ := e.do(t, "POST", "/claim/"+tok, ""); resp.StatusCode == 200 {
		t.Fatal("old link worked again after the peer was reactivated")
	}
}

// Claim requests with unknown tokens cannot grow the audit log without bound.
func TestUnknownClaimTokenAuditBounded(t *testing.T) {
	e := newEnv(t, nil)
	l, _ := audit.New(t.TempDir(), testMaster)
	h := api.NewServer(api.Options{
		Peers: e.peers, Secrets: e.secrets, Tokens: e.tokens, Mgr: e.mgr, Audit: l,
		Recon:  wg.NewReconciler(e.mgr, e.peers, e.secrets, e.dir),
		APIKey: testAPIKey, MasterSecret: testMaster, PublicBaseURL: "https://" + testDomain,
	}).Handler()
	for i := 0; i < 19; i++ { // below the per-client request limit of 20/min
		req := httptest.NewRequest(http.MethodPost, "/claim/nonexistent-token", nil)
		req.RemoteAddr = "203.0.113.9:1234"
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	entries, err := l.Tail(100)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 || len(entries) > 10 {
		t.Fatalf("%d audit entries for 19 unknown-token claims, want 1..10", len(entries))
	}
}
