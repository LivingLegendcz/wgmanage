package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// One client flooding the claim endpoints must hit its own limit without
// using up the shared limit, so other clients can still redeem their links.
func TestClaimFloodDoesNotBlockOtherClients(t *testing.T) {
	e := newEnv(t, nil)
	h := api.NewServer(api.Options{
		Peers: e.peers, Secrets: e.secrets, Tokens: e.tokens, Mgr: e.mgr,
		Recon:  wg.NewReconciler(e.mgr, e.peers, e.secrets, e.dir),
		APIKey: testAPIKey, MasterSecret: testMaster, PublicBaseURL: "https://" + testDomain,
	}).Handler()

	get := func(ip string) int {
		req := httptest.NewRequest(http.MethodGet, "/claim/does-not-exist", nil)
		req.RemoteAddr = ip + ":40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	limited := 0
	for i := 0; i < 700; i++ {
		if get("203.0.113.7") == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("the flooding client was never rate limited")
	}
	if code := get("198.51.100.20"); code == http.StatusTooManyRequests {
		t.Fatalf("another client got %d after one client flooded /claim", code)
	}
}
