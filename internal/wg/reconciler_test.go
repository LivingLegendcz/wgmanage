package wg

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/store"
)

type recordingMgr struct {
	degradedManager
	added int
}

func (r *recordingMgr) AddPeer(string, PeerConfig) error { r.added++; return nil }

// In degraded mode (no wgctrl) the reconciler must not try to add every peer
// on each run, and must not report that as an error.
func TestReconcileDegradedMode(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "peers.yaml"), []byte(`interfaces:
  wg0:
    name: wg0
    subnet: 10.10.0.0/24
    listen_port: 51820
    endpoint: vpn.example.com:51820
    peers:
      - id: p1
        name: alice
        public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        allowed_ips: 10.10.0.2/32
        enabled: true
`), 0644)
	os.WriteFile(filepath.Join(dir, "wg0.conf"), []byte("[Interface]\nPrivateKey = X\n"), 0600)
	secrets, _ := store.NewSecretStore(dir, testMaster)
	mgr := &recordingMgr{degradedManager: degradedManager{reason: "test"}}
	r := NewReconciler(mgr, store.NewPeerStore(dir), secrets, dir)
	if err := r.Reconcile(); err != nil {
		t.Fatalf("degraded reconcile returned error: %v", err)
	}
	if mgr.added != 0 {
		t.Fatalf("degraded reconcile tried to add %d peers", mgr.added)
	}
}
