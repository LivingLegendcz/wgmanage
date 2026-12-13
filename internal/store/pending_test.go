package store

import (
	"testing"
	"time"
)

func TestTokenPending(t *testing.T) {
	const master = "412e7967dbac39cd0dab75e53c1eaef9e40d79103be0250ff716b535909afe2e"
	s := NewTokenStore(t.TempDir())
	if s.Pending("x") {
		t.Fatal("pending without tokens.yaml")
	}
	tok, rec, err := s.Issue("peer1", master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Pending(tok) || s.Pending(tok+"x") || s.Pending("") {
		t.Fatal("wrong answer for an issued token")
	}
	if _, ok, err := s.Claim(tok); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if s.Pending(tok) {
		t.Fatal("used token still pending (index not rebuilt after the file changed)")
	}
	tok2, rec2, err := s.Issue("peer2", master, time.Hour)
	if err != nil || !s.Pending(tok2) {
		t.Fatalf("second token: %v", err)
	}
	if err := s.Revoke(rec2.ID); err != nil {
		t.Fatal(err)
	}
	if s.Pending(tok2) {
		t.Fatal("revoked token still pending")
	}
	_ = rec
}
