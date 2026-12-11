package tls

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// Run must return promptly after the context is cancelled (SIGTERM handling).
func TestRunStopsOnContextCancel(t *testing.T) {
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{
			InsecureHTTP: true,
			Listeners:    []Listener{{Addr: addr, Handler: http.NotFoundHandler()}},
		})
	}()
	// wait until listening
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(ShutdownTimeout + 2*time.Second):
		t.Fatal("Run did not stop after context cancel")
	}
}

func TestNewServerHasTimeouts(t *testing.T) {
	s := NewServer(http.NotFoundHandler())
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.IdleTimeout == 0 {
		t.Fatal("server timeouts must be set")
	}
}

func TestSelfSignedIsPersistent(t *testing.T) {
	dir := t.TempDir()
	_, fp1, err := LoadOrCreateSelfSigned(dir, []string{"203.0.113.5"})
	if err != nil {
		t.Fatal(err)
	}
	_, fp2, err := LoadOrCreateSelfSigned(dir, []string{"203.0.113.5"})
	if err != nil {
		t.Fatal(err)
	}
	if fp1 != fp2 {
		t.Fatal("certificate must be reused across restarts")
	}
}
