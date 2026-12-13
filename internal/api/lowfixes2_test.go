package api_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// Many /64s of one /48 cannot use up the global claim limit: the /48 is
// limited on its own, and clients elsewhere still get through.
func TestClaimFloodFromOneSlash48(t *testing.T) {
	e := newEnv(t, nil)
	h := api.NewServer(api.Options{
		Peers: e.peers, Secrets: e.secrets, Tokens: e.tokens, Mgr: e.mgr,
		Recon:  wg.NewReconciler(e.mgr, e.peers, e.secrets, e.dir),
		APIKey: testAPIKey, MasterSecret: testMaster, PublicBaseURL: "https://" + testDomain,
	}).Handler()
	get := func(ip string) int {
		req := httptest.NewRequest(http.MethodGet, "/claim/does-not-exist", nil)
		req.RemoteAddr = "[" + ip + "]:40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	passed := 0
	for i := 0; i < 1000; i++ { // 1000 different /64s inside 2001:db8:1::/48
		if get(fmt.Sprintf("2001:db8:1:%x::1", i)) != http.StatusTooManyRequests {
			passed++
		}
	}
	if passed > 61 {
		t.Fatalf("%d requests from one /48 passed, want at most 60", passed)
	}
	if code := get("2001:db8:2::1"); code == http.StatusTooManyRequests {
		t.Fatalf("a client from another /48 got %d", code)
	}
}

// A peer added while the interface cannot be read is not put into the kernel
// directly (it would not be managed); the reconcile that reads the kernel
// adds it, and it can then be disabled.
func TestAddWhileKernelUnreadableLeavesKernelToReconcile(t *testing.T) {
	e := newEnv(t, nil)
	e.mgr.statsErr = errors.New("no such device")
	p := e.addPeer(t, `{"name":"late"}`)
	if e.mgr.has(p.PublicKey) {
		t.Fatal("peer added to the kernel although its key is not managed")
	}
	if resp, b := e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/rotate-keys", "{}"); resp.StatusCode != 200 {
		t.Fatalf("rotate: %d %s", resp.StatusCode, b)
	}
	pf, _ := e.peers.Load()
	key := wg.FindPeer(pf.Interfaces["wg0"], p.ID).PublicKey
	if e.mgr.has(key) {
		t.Fatal("rotated key added to the kernel although it is not managed")
	}
}
