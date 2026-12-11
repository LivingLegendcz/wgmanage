package wg_test

import (
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"

	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

func TestGenerateKeyPair(t *testing.T) {
	kp, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if len(kp.PublicKey) < 40 {
		t.Errorf("public key too short: %q", kp.PublicKey)
	}
	if len(kp.PrivateKey) < 40 {
		t.Errorf("private key too short: %q", kp.PrivateKey)
	}
	if len(kp.PresharedKey) < 40 {
		t.Errorf("preshared key too short: %q", kp.PresharedKey)
	}
	// Different calls should yield different keys
	kp2, _ := wg.GenerateKeyPair()
	if kp.PublicKey == kp2.PublicKey {
		t.Error("two calls returned same public key")
	}
}

func TestNextFreeIP(t *testing.T) {
	peers := func(ips ...string) []model.Peer {
		var out []model.Peer
		for _, ip := range ips {
			out = append(out, model.Peer{AllowedIPs: ip})
		}
		return out
	}
	tests := []struct {
		iface model.Interface
		want  string
	}{
		{model.Interface{Subnet: "10.10.0.0/24"}, "10.10.0.2/32"},
		{model.Interface{Subnet: "10.10.0.0/24", Peers: peers("10.10.0.2/32")}, "10.10.0.3/32"},
		{model.Interface{Subnet: "10.10.0.0/24", Peers: peers("10.10.0.2/32", "10.10.0.4/32")}, "10.10.0.3/32"},
		// Secondary AllowedIPs entries and kernel ordering are respected.
		{model.Interface{Subnet: "10.10.0.0/24", Peers: peers("192.168.1.0/24, 10.10.0.2/32", "10.10.0.3/32, 10.10.0.4/32")}, "10.10.0.5/32"},
		// Server address .254 (imported) is never handed out, nor is broadcast .255.
		{model.Interface{Subnet: "10.10.0.0/29", Address: "10.10.0.6/29", Peers: peers("10.10.0.2/32", "10.10.0.3/32", "10.10.0.4/32")}, "10.10.0.5/32"},
		{model.Interface{Subnet: "fd00::/120"}, "fd00::2/128"},
	}
	for _, tc := range tests {
		got, err := store.NextFreeIP(&tc.iface)
		if err != nil {
			t.Errorf("NextFreeIP(%+v): %v", tc.iface, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NextFreeIP(%+v) = %q, want %q", tc.iface, got, tc.want)
		}
	}
	full := model.Interface{Subnet: "10.10.0.0/29", Address: "10.10.0.6/29", Peers: peers("10.10.0.2/32", "10.10.0.3/32", "10.10.0.4/32", "10.10.0.5/32")}
	if got, err := store.NextFreeIP(&full); err == nil {
		t.Errorf("full subnet: got %q, want error (.6 is the server, .7 broadcast)", got)
	}
}

func TestServerIP(t *testing.T) {
	ip, err := wg.ServerIP("10.10.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if ip != "10.10.0.1" {
		t.Errorf("ServerIP = %q, want 10.10.0.1", ip)
	}
}

// Finding 7: the port of each interface is used, IPv6 gets brackets.
func TestEndpointFor(t *testing.T) {
	for _, tc := range []struct {
		hint   string
		port   int
		single bool
		want   string
	}{
		{"vpn.example.com", 51821, false, "vpn.example.com:51821"},
		{"vpn.example.com:443", 51821, true, "vpn.example.com:443"},
		{"vpn.example.com:443", 51821, false, "vpn.example.com:51821"},
		{"2001:db8::1", 51820, true, "[2001:db8::1]:51820"},
		{"[2001:db8::1]", 51820, true, "[2001:db8::1]:51820"},
		{"", 51822, true, "<your-server-domain>:51822"},
	} {
		if got := wg.EndpointFor(tc.hint, tc.port, tc.single); got != tc.want {
			t.Errorf("EndpointFor(%q, %d, %v) = %q, want %q", tc.hint, tc.port, tc.single, got, tc.want)
		}
	}
}
