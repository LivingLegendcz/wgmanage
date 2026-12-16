package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/model"
)

func doJSON(t *testing.T, method, url, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+testAPIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestRouteModesInConfig(t *testing.T) {
	ts, _, _, _ := setupTestServer(t)
	base := ts.URL + "/api/v1/interfaces/wg0"

	code, b := doJSON(t, "POST", base+"/peers", `{"name":"split","route_mode":"split","routes":"192.168.1.0/24"}`)
	if code != 200 {
		t.Fatalf("add: %d %s", code, b)
	}
	var p model.Peer
	json.Unmarshal(b, &p)
	if p.RouteMode != "split" || p.Routes != "192.168.1.0/24" {
		t.Fatalf("stored %+v", p)
	}
	code, b = doJSON(t, "GET", base+"/peers/"+p.ID+"/config", "")
	if code != 200 || !strings.Contains(string(b), "AllowedIPs = 10.10.0.0/24, 192.168.1.0/24\n") || !strings.Contains(string(b), "# Mode: VPN network only") {
		t.Fatalf("config: %d\n%s", code, b)
	}

	// Back to the interface default, which is then changed to full_nokill.
	if code, b = doJSON(t, "PATCH", base+"/peers/"+p.ID, `{"route_mode":""}`); code != 200 {
		t.Fatalf("patch peer: %d %s", code, b)
	}
	if code, b = doJSON(t, "PATCH", base, `{"route_mode":"full_nokill"}`); code != 200 {
		t.Fatalf("patch iface: %d %s", code, b)
	}
	_, b = doJSON(t, "GET", base+"/peers/"+p.ID+"/config", "")
	if !strings.Contains(string(b), "AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1\n") {
		t.Fatalf("config after iface patch:\n%s", b)
	}

	for _, bad := range []string{
		`{"name":"x1","route_mode":"bogus"}`,
		`{"name":"x2","route_mode":"custom"}`,
		`{"name":"x3","routes":"not-a-net"}`,
		`{"name":"x4","routes":"10.0.0.0/8\nPostUp = id"}`,
	} {
		if code, b := doJSON(t, "POST", base+"/peers", bad); code != 400 {
			t.Errorf("%s: want 400, got %d %s", bad, code, b)
		}
	}
	if code, _ := doJSON(t, "PATCH", base+"/peers/"+p.ID, `{"route_mode":"custom","routes":""}`); code != 400 {
		t.Errorf("custom without routes via patch: %d", code)
	}
	if code, _ := doJSON(t, "PATCH", base, `{"route_mode":"custom"}`); code != 400 {
		t.Errorf("custom on interface: %d", code)
	}
	if code, _ := doJSON(t, "PATCH", ts.URL+"/api/v1/interfaces/nope", `{"route_mode":"split"}`); code != 404 {
		t.Errorf("unknown interface: %d", code)
	}
	code, b = doJSON(t, "GET", ts.URL+"/api/v1/route-modes", "")
	if code != 200 || !strings.Contains(string(b), `"full_lan"`) {
		t.Fatalf("route-modes: %d %s", code, b)
	}
}
