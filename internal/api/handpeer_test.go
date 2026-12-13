package api_test

import (
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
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

// Deleting, rotating or claiming a peer that declares the key of a
// hand-configured peer (a hand-edited peers.yaml) never removes the
// hand-configured peer from the kernel.
func TestOpsOnSameKeyPeerKeepHandPeer(t *testing.T) {
	for _, op := range []string{"delete", "rotate", "claim"} {
		t.Run(op, func(t *testing.T) {
			e := newEnv(t, nil)
			hand := handPeer(t, e)
			e.secrets.Set("x", &model.Secret{PresharedKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
			e.peers.SaveBatch(func(pf *store.PeersFile) bool {
				i := pf.Interfaces["wg0"]
				i.Peers = append(i.Peers, model.Peer{ID: "x", Name: "dup", PublicKey: hand, AllowedIPs: "10.10.0.9/32", Enabled: true})
				return true
			})
			var resp *http.Response
			var b []byte
			switch op {
			case "delete":
				resp, b = e.do(t, "DELETE", "/api/v1/interfaces/wg0/peers/x", "")
			case "rotate":
				resp, b = e.do(t, "POST", "/api/v1/interfaces/wg0/peers/x/rotate-keys", "{}")
			case "claim":
				tok := e.newToken(t, "x")["token"]
				_, pub := clientKey(t)
				resp, b = e.do(t, "POST", "/claim/"+tok+"/pubkey", `{"public_key":"`+pub+`"}`)
			}
			if resp.StatusCode >= 300 {
				t.Fatalf("%s: %d %s", op, resp.StatusCode, b)
			}
			e.mgr.mu.Lock()
			defer e.mgr.mu.Unlock()
			if slices.Contains(e.mgr.removed, hand) {
				t.Fatalf("%s removed the hand-configured peer from the kernel", op)
			}
		})
	}
}

// While the interface is down and its hand-configured peers were never seen,
// a client-supplied key is refused with 503 and the claim link survives.
func TestClientKeyRefusedWhileKernelUnknown(t *testing.T) {
	e := newEnv(t, nil)
	e.mgr.statsErr = errors.New("no such device") // down since the service started
	p := e.addPeer(t, `{"name":"alice"}`)
	tok := e.newToken(t, p.ID)["token"]

	_, pub := clientKey(t)
	if resp, b := e.do(t, "POST", "/claim/"+tok+"/pubkey", `{"public_key":"`+pub+`"}`); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("claim while kernel unknown: want 503, got %d %s", resp.StatusCode, b)
	}
	_, pub2 := clientKey(t)
	if resp, b := e.do(t, "POST", "/api/v1/interfaces/wg0/peers", `{"name":"byok","public_key":"`+pub2+`"}`); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("BYOK add while kernel unknown: want 503, got %d %s", resp.StatusCode, b)
	}
	// Server-generated keys are random and still work.
	e.addPeer(t, `{"name":"generated"}`)

	e.mgr.mu.Lock()
	e.mgr.statsErr = nil
	e.mgr.mu.Unlock()
	if resp, b := e.do(t, "POST", "/claim/"+tok+"/pubkey", `{"public_key":"`+pub+`"}`); resp.StatusCode != 200 {
		t.Fatalf("claim once the interface is up: %d %s", resp.StatusCode, b)
	}
}
