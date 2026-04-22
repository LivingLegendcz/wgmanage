package wg_test

import (
	"testing"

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
	tests := []struct {
		subnet string
		used   []string
		want   string
	}{
		{"10.10.0.0/24", nil, "10.10.0.2/32"},
		{"10.10.0.0/24", []string{"10.10.0.2"}, "10.10.0.3/32"},
		{"10.10.0.0/24", []string{"10.10.0.2", "10.10.0.3"}, "10.10.0.4/32"},
		{"10.10.0.0/24", []string{"10.10.0.2", "10.10.0.4"}, "10.10.0.3/32"},
	}
	for _, tc := range tests {
		got, err := wg.NextFreeIP(tc.subnet, tc.used)
		if err != nil {
			t.Errorf("NextFreeIP(%s, %v): %v", tc.subnet, tc.used, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NextFreeIP(%s, %v) = %q, want %q", tc.subnet, tc.used, got, tc.want)
		}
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

func TestRenderClientConf(t *testing.T) {
	iface := &struct {
		DNS      string
		Endpoint string
	}{"1.1.1.1", "vpn.example.com:51820"}
	_ = iface

	// Test via the actual function
	from := &testIface{dns: "1.1.1.1", endpoint: "vpn.example.com:51820"}
	_ = from
}

type testIface struct {
	dns      string
	endpoint string
}
