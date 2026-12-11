package token

import "testing"

func TestGenerateVerify(t *testing.T) {
	tok, err := Generate("peer-1", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(tok, "peer-1", "secret") {
		t.Fatal("valid token rejected")
	}
	if Verify(tok, "peer-2", "secret") || Verify(tok, "peer-1", "other") || Verify(tok[:20], "peer-1", "secret") {
		t.Fatal("invalid token accepted")
	}
	if Hash(tok) == tok || len(Hash(tok)) != 64 {
		t.Fatal("hash looks wrong")
	}
}
