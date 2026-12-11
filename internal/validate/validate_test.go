package validate

import "testing"

func TestInterfaceName(t *testing.T) {
	for _, ok := range []string{"wg0", "wg-office", "a.b_c=d+e"} {
		if err := InterfaceName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "..", ".", "../etc", "wg0/x", "a234567890123456", "wg 0", "wg0\n"} {
		if InterfaceName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestEndpointDNSSubnet(t *testing.T) {
	for _, ok := range []string{"vpn.example.com:51820", "203.0.113.1:1", "[2001:db8::1]:51820"} {
		if err := Endpoint(ok); err != nil {
			t.Errorf("endpoint %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"vpn", "vpn.example.com:0", "a\nb:51820", "a b:1", "-x.com:1"} {
		if Endpoint(bad) == nil {
			t.Errorf("endpoint %q accepted", bad)
		}
	}
	if err := DNS("1.1.1.1, 2606:4700:4700::1111"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"dns.google", "1.1.1.1\nPostUp=x"} {
		if DNS(bad) == nil {
			t.Errorf("dns %q accepted", bad)
		}
	}
	if Subnet("10.0.0.0/8") == nil || Subnet("10.0.0.0/31") == nil || Subnet("x") == nil {
		t.Error("invalid subnet accepted")
	}
	if err := Subnet("10.10.0.0/24"); err != nil {
		t.Error(err)
	}
}

func TestSanitizePeerName(t *testing.T) {
	if got := SanitizePeerName("laptop\nPostUp = id", "fb"); got != "laptop-PostUp - id" {
		t.Errorf("got %q", got)
	}
	if got := SanitizePeerName("o'brien", "fb"); got != "o-brien" {
		t.Errorf("got %q", got)
	}
	if got := SanitizePeerName("", "fb"); got != "fb" {
		t.Errorf("got %q", got)
	}
}
