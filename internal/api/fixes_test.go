package api_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
)

func (e *env) claim(t *testing.T, claimURL string) (*http.Response, string) {
	t.Helper()
	u, _ := url.Parse(claimURL)
	resp, err := http.PostForm(e.ts.URL+u.Path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp, sb.String()
}

// Finding 1 (high): IPv6 zone with a newline must be rejected by the API.
func TestAddInterfaceRejectsIPv6ZoneInjection(t *testing.T) {
	e := newEnv(t, nil)
	for name, body := range map[string]string{
		"dns zone":      `{"name":"wg1","subnet":"10.20.0.0/24","listen_port":51821,"endpoint":"vpn.example.com:51820","dns":"fe80::1%x\nPostUp = touch /tmp/pwned"}`,
		"endpoint zone": `{"name":"wg1","subnet":"10.20.0.0/24","listen_port":51821,"endpoint":"[fe80::1%x\nPostUp = touch /tmp/pwned]:51820"}`,
	} {
		if resp, b := e.do(t, "POST", "/api/v1/interfaces", body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d %s", name, resp.StatusCode, b)
		}
	}
}

// Finding 14: overlapping subnets and duplicate listen ports are refused.
func TestAddInterfaceCollisions(t *testing.T) {
	e := newEnv(t, nil)
	for name, body := range map[string]string{
		"same subnet":  `{"name":"wg8","subnet":"10.10.0.0/24","listen_port":51830,"endpoint":"vpn.example.com:51830"}`,
		"inner subnet": `{"name":"wg8","subnet":"10.10.0.128/25","listen_port":51830,"endpoint":"vpn.example.com:51830"}`,
		"same port":    `{"name":"wg8","subnet":"10.30.0.0/24","endpoint":"vpn.example.com:51820"}`,
	} {
		if resp, b := e.do(t, "POST", "/api/v1/interfaces", body); resp.StatusCode != http.StatusConflict {
			t.Errorf("%s: want 409, got %d %s", name, resp.StatusCode, b)
		}
	}
}

// Finding 4: rotate-keys, disable and delete revoke issued claim links;
// a link of a disabled peer does not work.
func TestClaimLinksRevoked(t *testing.T) {
	e := newEnv(t, nil)

	p := e.addPeer(t, `{"name":"rotate"}`)
	tok := e.newToken(t, p.ID)
	if resp, b := e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/rotate-keys", ""); resp.StatusCode != 200 {
		t.Fatalf("rotate: %d %s", resp.StatusCode, b)
	}
	if resp, body := e.claim(t, tok["claim_url"]); resp.StatusCode != http.StatusGone || strings.Contains(body, "PrivateKey") {
		t.Fatalf("old link after rotate-keys: %d %s", resp.StatusCode, body)
	}

	p = e.addPeer(t, `{"name":"disable"}`)
	tok = e.newToken(t, p.ID)
	e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/disable", "")
	e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/enable", "")
	if resp, _ := e.claim(t, tok["claim_url"]); resp.StatusCode != http.StatusGone {
		t.Fatalf("link after disable+enable: %d", resp.StatusCode)
	}

	p = e.addPeer(t, `{"name":"patchoff"}`)
	tok = e.newToken(t, p.ID)
	e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"enabled":false}`)
	e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"enabled":true}`)
	if resp, _ := e.claim(t, tok["claim_url"]); resp.StatusCode != http.StatusGone {
		t.Fatalf("link after PATCH disable: %d", resp.StatusCode)
	}

	p = e.addPeer(t, `{"name":"deleted"}`)
	e.newToken(t, p.ID)
	e.do(t, "DELETE", "/api/v1/interfaces/wg0/peers/"+p.ID, "")
	toks, _ := e.tokens.ForPeer(p.ID)
	if len(toks) != 1 || !toks[0].Used {
		t.Fatalf("token of deleted peer not revoked: %+v", toks)
	}

	// Disabled in peers.yaml directly (e.g. by the CLI) → link refused too.
	p = e.addPeer(t, `{"name":"yamloff"}`)
	tok = e.newToken(t, p.ID)
	e.peers.UpdatePeer("wg0", p.ID, func(pp *model.Peer) error { pp.Enabled = false; return nil })
	if resp, _ := e.claim(t, tok["claim_url"]); resp.StatusCode != http.StatusGone {
		t.Fatalf("link of disabled peer: %d", resp.StatusCode)
	}

	// Sanity: a valid link still works.
	p = e.addPeer(t, `{"name":"ok"}`)
	tok = e.newToken(t, p.ID)
	if resp, body := e.claim(t, tok["claim_url"]); resp.StatusCode != 200 || !strings.Contains(body, "PrivateKey") {
		t.Fatalf("valid link: %d", resp.StatusCode)
	}
}

// Finding 10: expiry is enforced everywhere — an expired peer cannot be
// re-enabled, created already expired, or claimed.
func TestExpiredPeer(t *testing.T) {
	e := newEnv(t, nil)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if resp, _ := e.do(t, "POST", "/api/v1/interfaces/wg0/peers", `{"name":"old","expires_at":"`+past+`"}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("add already expired peer: want 400, got %d", resp.StatusCode)
	}
	p := e.addPeer(t, `{"name":"exp"}`)
	tok := e.newToken(t, p.ID)
	e.peers.UpdatePeer("wg0", p.ID, func(pp *model.Peer) error {
		t := time.Now().Add(-time.Minute)
		pp.ExpiresAt = &t
		return nil
	})
	if resp, _ := e.claim(t, tok["claim_url"]); resp.StatusCode != http.StatusGone {
		t.Errorf("claim of expired peer: want 410, got %d", resp.StatusCode)
	}
	if resp, _ := e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/tokens", `{}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("token for expired peer: want 409, got %d", resp.StatusCode)
	}
	e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/disable", "")
	if resp, _ := e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+p.ID+"/enable", ""); resp.StatusCode != http.StatusConflict {
		t.Errorf("enable expired peer: want 409, got %d", resp.StatusCode)
	}
	if resp, _ := e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"enabled":true}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("PATCH enable expired peer: want 409, got %d", resp.StatusCode)
	}
	// Enabling together with a new expiry (or none) is fine.
	if resp, b := e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+p.ID, `{"enabled":true,"expires_at":null}`); resp.StatusCode != 200 {
		t.Errorf("PATCH enable + clear expiry: %d %s", resp.StatusCode, b)
	}
}

// Finding 13: unreadable secrets are a server error, not "imported peer".
func TestConfigWithUnreadableSecrets(t *testing.T) {
	e := newEnv(t, nil)
	p := e.addPeer(t, `{"name":"x"}`)
	// Corrupt the ciphertext (as with a wrong master_secret).
	e.secrets.Set(p.ID, &model.Secret{PrivateKey: "k"})
	pf := e.dir + "/peers-secrets.yaml"
	b, _ := os.ReadFile(pf)
	os.WriteFile(pf, []byte(strings.Replace(string(b), "private_key: v2:", "private_key: v2:AAAA", 1)), 0600)
	resp, body := e.do(t, "GET", "/api/v1/interfaces/wg0/peers/"+p.ID+"/config", "")
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d %s", resp.StatusCode, body)
	}
	var m map[string]string
	json.Unmarshal(body, &m)
	if strings.Contains(m["error"], "imported") {
		t.Fatalf("misleading error: %s", body)
	}
}
