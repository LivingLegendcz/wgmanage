// Package validate contains input validation shared by the HTTP API, CLI and
// importer. Every value that ends up in a WireGuard config file (rendered via
// text/template, which does not escape anything) must pass through here first,
// otherwise a newline in e.g. a peer name becomes a new `PostUp = …` line that
// wg-quick executes as root.
package validate

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var (
	// Linux limits interface names to 15 bytes (IFNAMSIZ-1); wg-quick accepts this charset.
	ifaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)
	// RFC 1123 hostname (labels of letters/digits/hyphens, separated by dots).
	hostnameRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// MinIPv4PrefixLen limits the size of a WireGuard subnet. Larger subnets make
// free-IP allocation iterate over millions of addresses (DoS).
const (
	MinIPv4PrefixLen = 16
	MinIPv6PrefixLen = 112
)

// InterfaceName validates a WireGuard interface name. The name is used in file
// paths (/etc/wireguard/<name>.conf), so anything else is rejected.
func InterfaceName(name string) error {
	if !ifaceNameRe.MatchString(name) || name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q (allowed: 1-15 chars of a-z A-Z 0-9 _ = + . -)", name)
	}
	return nil
}

// PeerName validates a human readable peer name.
func PeerName(name string) error {
	if name == "" {
		return fmt.Errorf("name is required")
	}
	if len(name) > 64 {
		return fmt.Errorf("name must be 64 characters or fewer")
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' && r != '.' && r != ' ' {
			return fmt.Errorf("name contains invalid character %q (allowed: letters, digits, - _ . space)", r)
		}
	}
	return nil
}

// SanitizePeerName turns an arbitrary string (e.g. an imported file name) into
// a valid peer name by replacing disallowed characters with '-'. Returns
// fallback when nothing usable remains.
func SanitizePeerName(s, fallback string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' || r == ' ' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 64 {
		out = out[:64]
	}
	if PeerName(out) != nil {
		return fallback
	}
	return out
}

// Subnet validates a WireGuard subnet in CIDR notation and limits its size.
func Subnet(s string) error {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return fmt.Errorf("subnet must be valid CIDR (e.g. 10.10.0.0/24): %w", err)
	}
	if p.Addr().Is4() && p.Bits() < MinIPv4PrefixLen {
		return fmt.Errorf("subnet %s is too large (minimum prefix /%d)", s, MinIPv4PrefixLen)
	}
	if p.Addr().Is6() && p.Bits() < MinIPv6PrefixLen {
		return fmt.Errorf("subnet %s is too large (minimum prefix /%d)", s, MinIPv6PrefixLen)
	}
	if (p.Addr().Is4() && p.Bits() > 30) || (p.Addr().Is6() && p.Bits() > 126) {
		return fmt.Errorf("subnet %s is too small", s)
	}
	return nil
}

// Endpoint validates host:port where host is a hostname or an IP address.
func Endpoint(s string) error {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return fmt.Errorf("endpoint must be host:port (e.g. vpn.example.com:51820)")
	}
	if err := Port(portStr); err != nil {
		return fmt.Errorf("endpoint: %w", err)
	}
	if err := IPOrHostname(host); err != nil {
		return fmt.Errorf("endpoint: %w", err)
	}
	return nil
}

// IPOrHostname accepts an IP address without an IPv6 zone, or an RFC 1123
// hostname. netip.ParseAddr accepts a zone with arbitrary characters
// ("fe80::1%x\nPostUp = …"), so zones are rejected explicitly: they make no
// sense in a WireGuard endpoint or DNS server anyway.
func IPOrHostname(host string) error {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("IPv6 zone (%%…) is not allowed in %q", host)
		}
		return nil
	}
	if strings.Contains(host, "%") || len(host) > 253 || !hostnameRe.MatchString(host) {
		return fmt.Errorf("%q is not a valid hostname or IP address", host)
	}
	return nil
}

// Port validates a TCP/UDP port number given as a string.
func Port(s string) error {
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("port must be 1-65535")
	}
	return nil
}

// DNS validates the wg-quick DNS value: a comma separated list of DNS server
// IP addresses and, optionally, search domains (`10.0.0.1, corp.lan`), as
// wg-quick accepts both. At least one entry must be an IP address.
// Empty string is allowed (no DNS line in the client config).
func DNS(s string) error {
	if err := ConfValue("dns", s); err != nil {
		return err
	}
	if strings.TrimSpace(s) == "" {
		return nil
	}
	hasIP := false
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if err := IPOrHostname(part); err != nil {
			return fmt.Errorf("dns must be a comma separated list of IP addresses and search domains: %w", err)
		}
		if _, err := netip.ParseAddr(part); err == nil {
			hasIP = true
		}
	}
	if !hasIP {
		return fmt.Errorf("dns must contain at least one DNS server IP address")
	}
	return nil
}

// ConfValue rejects characters that would let a value escape its line in a
// wg-quick INI file: any control character (CR/LF start a new key), '#'
// starts a comment, '[' a section and '%' is expanded by wg-quick hooks.
// Applied to EVERY value written into a config file, as the last line of
// defence independent of the type-specific validators above.
func ConfValue(field, v string) error {
	if strings.ContainsAny(v, "#[]%") {
		return fmt.Errorf("%s contains forbidden characters ('#', '[', ']' or '%%')", field)
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}
