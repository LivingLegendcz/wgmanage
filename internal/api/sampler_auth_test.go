package api_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/api"
)

// A flood of cheap unauthenticated requests must not hide a failed login of
// another request from the log that fail2ban reads.
func TestFloodDoesNotHideAuthFailed(t *testing.T) {
	e := newEnv(t, nil)
	api.ResetLogSamplers()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	for i := 0; i < 60; i++ {
		r, err := http.Get(e.ts.URL + "/assets/nope")
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
	}
	req, _ := http.NewRequest("GET", e.ts.URL+"/api/v1/interfaces", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", r.StatusCode)
	}
	if !strings.Contains(buf.String(), "auth failed") {
		t.Fatal("'auth failed' line missing from the log after a flood")
	}
}
