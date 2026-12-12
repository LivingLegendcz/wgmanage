package api_test

import (
	"strings"
	"testing"
)

// Unauthenticated requests must not be able to grow the audit log without
// bound: the logged path is truncated and the number of auth.failed entries
// per client per minute is capped.
func TestAuthFailedEntriesAreBounded(t *testing.T) {
	e, l := newAuditedEnv(t)
	long := "/api/v1/" + strings.Repeat("A", 8000)
	for i := 0; i < 50; i++ {
		resp, _ := e.do(t, "GET", long, "", "Authorization", "Bearer wrong")
		if resp.StatusCode != 401 {
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
	}
	entries, err := l.Tail(1000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, en := range entries {
		if en.Action != "auth.failed" {
			continue
		}
		n++
		if len(en.Details) > 600 {
			t.Errorf("auth.failed entry details are %d bytes", len(en.Details))
		}
	}
	if n == 0 || n > 10 {
		t.Fatalf("recorded %d auth.failed entries for 50 failures, want 1..10", n)
	}
	if v := l.Verify(); !v.OK {
		t.Fatalf("audit chain broken: %+v", v)
	}
}
