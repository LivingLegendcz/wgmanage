package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func record(t *testing.T, l *Log, action string) {
	t.Helper()
	if err := l.Record(Event{Actor: "test", Action: action, PeerID: "p1", Details: map[string]any{"n": 1}}); err != nil {
		t.Fatal(err)
	}
}

func TestChainVerifies(t *testing.T) {
	dir := t.TempDir()
	l, _ := New(dir, "secret")
	for _, a := range []string{"peer.create", "peer.disable", "peer.delete"} {
		record(t, l, a)
	}
	res := l.Verify()
	if !res.OK || res.Entries != 3 {
		t.Fatalf("verify: %+v", res)
	}
	tail, err := l.Tail(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(tail) != 2 || tail[0].Action != "peer.delete" || tail[0].Seq != 3 || tail[1].Seq != 2 {
		t.Fatalf("tail: %+v", tail)
	}
}

func TestDetectsTampering(t *testing.T) {
	cases := map[string]func(lines []string) []string{
		"modified": func(l []string) []string {
			l[1] = strings.Replace(l[1], "peer.disable", "peer.enable", 1)
			return l
		},
		"deleted": func(l []string) []string { return append(l[:1], l[2:]...) },
		"reordered": func(l []string) []string {
			l[0], l[1] = l[1], l[0]
			return l
		},
		"truncated-head": func(l []string) []string { return l[1:] },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			l, _ := New(dir, "secret")
			for _, a := range []string{"peer.create", "peer.disable", "peer.delete"} {
				record(t, l, a)
			}
			data, _ := os.ReadFile(l.Path())
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			lines = mutate(lines)
			if err := os.WriteFile(l.Path(), []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if res := l.Verify(); res.OK {
				t.Fatalf("tampering not detected: %+v", res)
			}
		})
	}
}

func TestWrongKeyFails(t *testing.T) {
	dir := t.TempDir()
	l, _ := New(dir, "secret")
	record(t, l, "a")
	other, _ := New(dir, "other-secret")
	if res := other.Verify(); res.OK {
		t.Fatal("chain verified with a different key")
	}
}

// Recomputing plain SHA-256 hashes is not enough to forge the keyed chain.
func TestForgeryWithoutKeyFails(t *testing.T) {
	dir := t.TempDir()
	l, _ := New(dir, "secret")
	record(t, l, "a")
	unkeyed, _ := New(t.TempDir(), "")
	unkeyed.path = filepath.Join(t.TempDir(), FileName)
	record(t, unkeyed, "forged")
	forged, _ := os.ReadFile(unkeyed.Path())
	if err := os.WriteFile(l.Path(), forged, 0600); err != nil {
		t.Fatal(err)
	}
	if res := l.Verify(); res.OK {
		t.Fatal("forged unkeyed chain accepted")
	}
}

func TestConcurrentAppends(t *testing.T) {
	dir := t.TempDir()
	l1, _ := New(dir, "s")
	l2, _ := New(dir, "s") // simulates a second process (CLI)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); record(t, l1, "x") }()
		go func() { defer wg.Done(); record(t, l2, "y") }()
	}
	wg.Wait()
	if res := l1.Verify(); !res.OK || res.Entries != 40 {
		t.Fatalf("verify: %+v", res)
	}
}

func TestNilLogIsNoop(t *testing.T) {
	var l *Log
	if err := l.Record(Event{Action: "x"}); err != nil {
		t.Fatal(err)
	}
	if !l.Verify().OK {
		t.Fatal("nil verify")
	}
}

func TestVerifyEmpty(t *testing.T) {
	if res := Verify(bytes.NewReader(nil), nil); !res.OK || res.Entries != 0 {
		t.Fatalf("%+v", res)
	}
}
