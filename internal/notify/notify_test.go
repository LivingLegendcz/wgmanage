package notify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// Finding #7: with a private key the claim link is end-to-end encrypted and
// never sent to the gateway in plaintext.
func TestThreemaE2E(t *testing.T) {
	gwPub, gwPriv, _ := box.GenerateKey(rand.Reader)
	rcptPub, rcptPriv, _ := box.GenerateKey(rand.Reader)
	const link = "https://vpn.example.com/claim/SECRET-TOKEN"
	var gotText string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/pubkeys/ECHOECHO":
			if r.URL.Query().Get("secret") != "s3cret" {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(hex.EncodeToString(rcptPub[:])))
		case r.Method == http.MethodPost && r.URL.Path == "/send_e2e":
			r.ParseForm()
			if strings.Contains(r.Form.Encode(), "SECRET-TOKEN") {
				t.Error("claim link sent to the gateway in plaintext")
			}
			nb, _ := hex.DecodeString(r.Form.Get("nonce"))
			bx, _ := hex.DecodeString(r.Form.Get("box"))
			var nonce [24]byte
			copy(nonce[:], nb)
			plain, ok := box.Open(nil, bx, &nonce, gwPub, rcptPriv)
			if !ok || plain[0] != 0x01 {
				t.Error("recipient cannot decrypt the message")
				w.WriteHeader(400)
				return
			}
			pad := int(plain[len(plain)-1])
			gotText = string(plain[1 : len(plain)-pad])
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	n := NewThreemaNotifier("*GATEWAY", "s3cret").WithE2E(gwPriv)
	n.baseURL = srv.URL
	if err := n.Send(context.Background(), Message{PeerName: "alice", ClaimURL: link, ExpiresAt: time.Now().Add(time.Hour), Recipient: "ECHOECHO"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotText, link) {
		t.Fatalf("decrypted text does not contain the link: %q", gotText)
	}

	if _, err := ParseThreemaPrivateKey("private:" + hex.EncodeToString(gwPriv[:])); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseThreemaPrivateKey("abcd"); err == nil {
		t.Fatal("short key accepted")
	}
}

// Finding #17 and N2 (attachment file name): TLS policy and file name.
func TestEmailTLSPolicy(t *testing.T) {
	no := false
	for _, tc := range []struct {
		host      string
		port      int
		starttls  *bool
		plaintext bool
	}{
		{"smtp.example.com", 587, nil, false},
		{"smtp.example.com", 25, nil, false},
		{"smtp.example.com", 25, &no, true},
		{"localhost", 25, nil, true},
	} {
		e := NewEmailNotifier(tc.host, tc.port, "", "", "a@example.com")
		e.STARTTLS = tc.starttls
		if got := e.allowsPlaintext(); got != tc.plaintext {
			t.Errorf("%s:%d starttls=%v: allowsPlaintext=%v, want %v", tc.host, tc.port, tc.starttls, got, tc.plaintext)
		}
	}
}
