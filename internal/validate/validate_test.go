package validate

import (
	"strings"
	"testing"
)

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

// Regression: netip.ParseAddr accepts an IPv6 zone with arbitrary characters,
// which let `PostUp = …` slip into client configs via DNS or Endpoint.
func TestIPv6ZoneRejected(t *testing.T) {
	for _, bad := range []string{"fe80::1%x\nPostUp = touch /tmp/pwned", "fe80::1%eth0", "1.1.1.1, fe80::1%x"} {
		if DNS(bad) == nil {
			t.Errorf("dns %q accepted", bad)
		}
	}
	for _, bad := range []string{"[fe80::1%x\nPostUp = touch /tmp/pwned]:51820", "[fe80::1%eth0]:51820"} {
		if Endpoint(bad) == nil {
			t.Errorf("endpoint %q accepted", bad)
		}
	}
}

// wg-quick accepts search domains in DNS (imported configs use them).
func TestDNSSearchDomain(t *testing.T) {
	for _, ok := range []string{"10.0.0.1, corp.lan", "10.0.0.1,corp.lan,example.com", "2001:db8::53, lan"} {
		if err := DNS(ok); err != nil {
			t.Errorf("dns %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"corp.lan", "10.0.0.1, -bad", "10.0.0.1, a b", "10.0.0.1, x#y"} {
		if DNS(bad) == nil {
			t.Errorf("dns %q accepted", bad)
		}
	}
}

func TestConfValue(t *testing.T) {
	for _, bad := range []string{"a\nb", "a\rb", "a\x00b", "a b", "a#b", "a[b", "a%ib", "a\tb"} {
		if ConfValue("f", bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := ConfValue("f", "10.0.0.1/32, 192.168.0.0/24"); err != nil {
		t.Error(err)
	}
}

func FuzzDNSEndpointNoInjection(f *testing.F) {
	for _, s := range []string{"1.1.1.1", "fe80::1%x\nPostUp=x", "10.0.0.1, corp.lan", "[::1]:1", "vpn.example.com:51820"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if DNS(s) == nil && ConfValue("dns", s) != nil {
			t.Fatalf("DNS accepted a value that cannot be written to a config: %q", s)
		}
		if Endpoint(s) == nil {
			stripped := strings.NewReplacer("[", "", "]", "").Replace(s)
			if ConfValue("endpoint", stripped) != nil {
				t.Fatalf("Endpoint accepted a value that cannot be written to a config: %q", s)
			}
		}
	})
}
