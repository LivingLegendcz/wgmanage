package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/go-chi/chi/v5"
)

// Finding W1: made-up links from more clients than the per-client tables
// hold must not lock out a user with a real link, from a new address.
func TestClaimGateFullTablesDoNotBlockRealLinks(t *testing.T) {
	tokens := store.NewTokenStore(t.TempDir())
	real, _, err := tokens.Issue("peer1", "412e7967dbac39cd0dab75e53c1eaef9e40d79103be0250ff716b535909afe2e", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.With((&Server{o: Options{Tokens: tokens}}).claimGate()).Get("/claim/{token}", func(w http.ResponseWriter, r *http.Request) {})
	get := func(path, ip string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = ip
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	for i := 0; i < rateLimitMaxEntries+1000; i++ {
		get(fmt.Sprintf("/claim/guess%d", i), fmt.Sprintf("[2001:%x:%x::1]:1", 0x100+i>>16, i&0xffff))
	}
	if c := get("/claim/guess-new", "198.51.100.1:1"); c != http.StatusTooManyRequests {
		t.Fatalf("made-up link after the flood: %d, want 429", c)
	}
	for _, ip := range []string{"203.0.113.50:1", "[2001:db8:ffff::5]:1"} {
		if c := get("/claim/"+real, ip); c != http.StatusOK {
			t.Fatalf("real link from %s: %d, want 200", ip, c)
		}
	}
}
