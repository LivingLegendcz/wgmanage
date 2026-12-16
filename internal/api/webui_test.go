package api_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// The peer list exposes the address the client last connected from, so the
// admin UI can show it in the peer detail.
func TestPeerListRemoteEndpoint(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"remote"}`)
	e.mgr.mu.Lock()
	e.mgr.stats = []wg.PeerStats{{PublicKey: p.PublicKey, LastHandshake: time.Now(), RxBytes: 10, TxBytes: 20, Endpoint: "198.51.100.7:40123"}}
	e.mgr.mu.Unlock()

	resp, b := e.do(t, "GET", "/api/v1/interfaces/wg0/peers", "")
	if resp.StatusCode != 200 {
		t.Fatalf("list: %d %s", resp.StatusCode, b)
	}
	var list []map[string]any
	if err := json.Unmarshal(b, &list); err != nil || len(list) != 1 {
		t.Fatalf("decode: %v %s", err, b)
	}
	if list[0]["remote_endpoint"] != "198.51.100.7:40123" || list[0]["online"] != true {
		t.Fatalf("remote_endpoint/online missing: %v", list[0])
	}
}

// A used link opened in a browser shows a readable page with the same 410
// status; POST and /download keep the plain-text error for scripts.
func TestClaimErrorPage(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"gone"}`)
	tok := e.newToken(t, p.ID)
	if resp, _ := e.claim(t, tok["claim_url"]); resp.StatusCode != 200 {
		t.Fatalf("first claim: %d", resp.StatusCode)
	}
	u, _ := url.Parse(tok["claim_url"])

	resp, err := http.Get(e.ts.URL + u.Path)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(string(body), "This link is no longer valid") || !strings.Contains(string(body), `<html lang="en">`) {
		t.Fatalf("GET used link: %d %q %s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	// ?lang= (the language switcher on the page) picks another language.
	resp, err = http.Get(e.ts.URL + u.Path + "?lang=cs")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone || !strings.Contains(string(body), "Odkaz už neplatí") || !strings.Contains(string(body), `<html lang="cs">`) {
		t.Fatalf("GET used link in Czech: %d %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "<script") || strings.Contains(string(body), "style=") {
		t.Fatal("error page must not contain inline script/style")
	}

	resp, _ = http.Get(e.ts.URL + u.Path + "/download")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone || strings.Contains(string(body), "<html") {
		t.Fatalf("download of used link: %d %s", resp.StatusCode, body)
	}

	resp, _ = http.Get(e.ts.URL + "/claim/doesnotexist")
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("unknown token: %d", resp.StatusCode)
	}
}

// Neither the admin UI nor the claim pages may rely on inline code: the CSP
// is script-src 'self' / style-src 'self'.
func TestWebUINoInlineCode(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"inline"}`)
	tok := e.newToken(t, p.ID)
	u, _ := url.Parse(tok["claim_url"])
	for _, path := range []string{"/", u.Path} {
		resp, err := http.Get(e.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		s := string(b)
		for _, bad := range []string{"<style", " style=", " onclick=", " onload=", " onsubmit=", "<script>", "javascript:"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s contains %q", path, bad)
			}
		}
	}
}
