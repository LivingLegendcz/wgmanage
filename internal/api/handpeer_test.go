package api_test

import (
	"net/http"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// handPeer puts a hand-configured peer (a [Peer] of wg0.conf) in the mock
// kernel and returns its public key.
func handPeer(t *testing.T, e *env) string {
	t.Helper()
	_, pub := clientKey(t)
	e.mgr.mu.Lock()
	e.mgr.stats = append(e.mgr.stats, wg.PeerStats{PublicKey: pub, AllowedIPs: []string{"10.20.0.0/24"}, PresharedKey: "hand-psk"})
	e.mgr.mu.Unlock()
	return pub
}

// A claim link holder cannot take over a hand-configured kernel peer by
// submitting its public key, and the link survives the attempt.
func TestClaimRefusesHandConfiguredKey(t *testing.T) {
	e := newEnv(t, nil)
	hand := handPeer(t, e)
	p := e.addPeer(t, `{"name":"alice"}`)
	tok := e.newToken(t, p.ID)["token"]

	resp, b := e.do(t, "POST", "/claim/"+tok+"/pubkey", `{"public_key":"`+hand+`"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("hand-configured key: want 409, got %d %s", resp.StatusCode, b)
	}
	if e.mgr.has(hand) {
		t.Fatal("hand-configured peer was reconfigured")
	}
	_, pub := clientKey(t)
	if resp, b := e.do(t, "POST", "/claim/"+tok+"/pubkey", `{"public_key":"`+pub+`"}`); resp.StatusCode != 200 {
		t.Fatalf("valid claim after the refused one: %d %s", resp.StatusCode, b)
	}
}

// An admin cannot create a bring-your-own-key peer with the public key of a
// hand-configured kernel peer.
func TestAddPeerRefusesHandConfiguredKey(t *testing.T) {
	e := newEnv(t, nil)
	hand := handPeer(t, e)
	resp, b := e.do(t, "POST", "/api/v1/interfaces/wg0/peers", `{"name":"byok","public_key":"`+hand+`"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("hand-configured key: want 409, got %d %s", resp.StatusCode, b)
	}
	if e.mgr.has(hand) {
		t.Fatal("hand-configured peer was reconfigured")
	}
	pf, _ := e.peers.Load()
	if n := len(pf.Interfaces["wg0"].Peers); n != 0 {
		t.Fatalf("%d peers stored, want 0", n)
	}
}
