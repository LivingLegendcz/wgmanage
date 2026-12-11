package main

import (
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// Finding 7: placeholder endpoints get the interface's own port, IPv6 hosts
// get brackets.
func TestFixPlaceholderEndpoints(t *testing.T) {
	dir := t.TempDir()
	peers := store.NewPeerStore(dir)
	peers.AddInterface("wg0", model.Interface{Name: "wg0", Subnet: "10.10.0.0/24", ListenPort: 51820, Endpoint: "<your-server-domain>:51820"})
	peers.AddInterface("wg1", model.Interface{Name: "wg1", Subnet: "10.11.0.0/24", ListenPort: 51821})
	peers.AddInterface("wg2", model.Interface{Name: "wg2", Subnet: "10.12.0.0/24", ListenPort: 51822, Endpoint: "vpn.example.com:51822"})
	fixPlaceholderEndpoints(peers, "2001:db8::5")
	pf, _ := peers.Load()
	for name, want := range map[string]string{"wg0": "[2001:db8::5]:51820", "wg1": "[2001:db8::5]:51821", "wg2": "vpn.example.com:51822"} {
		if got := pf.Interfaces[name].Endpoint; got != want {
			t.Errorf("%s: endpoint %q, want %q", name, got, want)
		}
	}
}
