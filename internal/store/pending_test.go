package store

import (
	"testing"
	"time"
)

func TestTokenKnown(t *testing.T) {
	const master = "412e7967dbac39cd0dab75e53c1eaef9e40d79103be0250ff716b535909afe2e"
	s := NewTokenStore(t.TempDir())
	if s.Known("x") {
		t.Fatal("known without tokens.yaml")
	}
	tok, _, err := s.Issue("peer1", master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Known(tok) || s.Known(tok+"x") || s.Known("") {
		t.Fatal("wrong answer for an issued token")
	}
	// A used token stays known, so its holder gets the "link already used"
	// page instead of sharing the budget of made-up links.
	if _, ok, err := s.Claim(tok); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if !s.Known(tok) {
		t.Fatal("used token not known")
	}
	// The index follows changes of the file.
	tok2, _, err := s.Issue("peer2", master, time.Hour)
	if err != nil || !s.Known(tok2) {
		t.Fatalf("second token: %v", err)
	}
}
