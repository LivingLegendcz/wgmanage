package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAssetsNoDirectoryListing(t *testing.T) {
	h := http.StripPrefix("", Assets())
	for path, want := range map[string]int{"/assets/": 404, "/assets/claim.js": 200} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("%s: %d, want %d", path, w.Code, want)
		}
	}
}
