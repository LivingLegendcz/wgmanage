package api_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// A flood of made-up claim links from many addresses exhausts the shared
// budget for bad tokens, but a user with a real link still gets in.
func TestClaimFloodDoesNotBlockRealLinks(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(dir+"/peers.yaml", []byte("interfaces:\n  wg0:\n    name: wg0\n    subnet: \"10.10.0.0/24\"\n    listen_port: 51820\n    endpoint: \"vpn.example.com:51820\"\n    peers: []\n"), 0644)
	peers := store.NewPeerStore(dir)
	secrets, _ := store.NewSecretStore(dir, testMaster)
	tokens := store.NewTokenStore(dir)
	mgr := &mockManager{addedPeers: make(map[string]wg.PeerConfig)}
	recon := wg.NewReconciler(mgr, peers, secrets, dir)
	h := api.NewServer(api.Options{Peers: peers, Secrets: secrets, Tokens: tokens, Mgr: mgr, Recon: recon,
		APIKey: testAPIKey, MasterSecret: testMaster, PublicBaseURL: "https://" + testDomain}).PublicHandler()
	real, _, err := tokens.Issue("peer1", testMaster, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path, ip string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = ip + ":1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 40; i++ {
		for j := 0; j < 20; j++ {
			get(fmt.Sprintf("/claim/guess%d_%d", i, j), fmt.Sprintf("198.51.100.%d", i+1))
		}
	}
	if c := get("/claim/another-guess", "203.0.113.49"); c != http.StatusTooManyRequests {
		t.Fatalf("bad token after the flood: %d, want 429 (shared budget exhausted)", c)
	}
	if c := get("/claim/"+real, "203.0.113.50"); c == http.StatusTooManyRequests {
		t.Fatal("real link refused after a flood of made-up links")
	}
}
