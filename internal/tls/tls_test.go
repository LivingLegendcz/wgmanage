package tls

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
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

// Finding 15: changed public IP → new certificate; loose key permissions fixed.
func TestSelfSignedHostChangeAndKeyPerms(t *testing.T) {
	dir := t.TempDir()
	_, fp1, err := LoadOrCreateSelfSigned(dir, []string{"203.0.113.5", "10.10.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(dir, "selfsigned.key"), 0644)
	_, fp2, err := LoadOrCreateSelfSigned(dir, []string{"203.0.113.5", "10.10.0.1"})
	if err != nil || fp1 != fp2 {
		t.Fatalf("unchanged hosts must reuse the certificate: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "selfsigned.key")); fi.Mode().Perm() != 0600 {
		t.Fatalf("key mode %v, want 0600", fi.Mode().Perm())
	}
	_, fp3, err := LoadOrCreateSelfSigned(dir, []string{"198.51.100.7", "10.10.0.1"})
	if err != nil || fp3 == fp1 {
		t.Fatalf("new public IP must regenerate the certificate (err %v)", err)
	}
	if fp, err := CertFingerprint(dir); err != nil || fp != fp3 {
		t.Fatalf("CertFingerprint = %q, %v; want %q", fp, err, fp3)
	}
}

// Finding 5: listen_public=":443" together with listen_https="10.10.0.1:443"
// must not fail with "address already in use".
func TestPlanListenersSharedPort(t *testing.T) {
	_, port, _ := net.SplitHostPort(freeAddr(t))
	admin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("admin")) })
	public := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("public")) })

	ls := PlanListeners("127.0.0.2:"+port, admin, ":"+port, public)
	if len(ls) != 1 || ls[0].Addr != ":"+port {
		t.Fatalf("expected one wildcard listener, got %+v", ls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, Options{InsecureHTTP: true, Listeners: ls}) }()

	get := func(host string) string {
		for i := 0; i < 50; i++ {
			resp, err := http.Get("http://" + net.JoinHostPort(host, port) + "/")
			if err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				return string(b)
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no answer on %s", host)
		return ""
	}
	if got := get("127.0.0.2"); got != "admin" {
		t.Errorf("request to admin IP served by %q", got)
	}
	if got := get("127.0.0.1"); got != "public" {
		t.Errorf("request to other IP served by %q", got)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if ls := PlanListeners("10.0.0.1:443", admin, "203.0.113.1:443", public); len(ls) != 2 {
		t.Errorf("distinct IPs must keep two listeners: %+v", ls)
	}
	if ls := PlanListeners("10.0.0.1:443", admin, "", public); len(ls) != 1 || ls[0].Addr != "10.0.0.1:443" {
		t.Errorf("no public listener: %+v", ls)
	}
}
