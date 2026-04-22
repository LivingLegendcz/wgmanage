package wg

import (
	"fmt"
	"net/netip"
)

// NextFreeIP finds the next unallocated host address in subnet,
// skipping the network address (.0), the server address (first host, e.g. .1),
// and any addresses already in used.
func NextFreeIP(subnet string, used []string) (string, error) {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", fmt.Errorf("parse subnet %s: %w", subnet, err)
	}
	prefix = prefix.Masked()

	usedSet := make(map[netip.Addr]bool, len(used))
	for _, u := range used {
		a, err := netip.ParseAddr(u)
		if err != nil {
			continue
		}
		usedSet[a.Unmap()] = true
	}

	// server IP is the first host (.1 in a /24)
	serverIP := prefix.Addr().Next()
	usedSet[serverIP] = true

	addr := prefix.Addr().Next().Next() // start at .2
	for prefix.Contains(addr) {
		if !addr.IsLoopback() && !usedSet[addr] {
			return addr.String() + "/32", nil
		}
		addr = addr.Next()
	}
	return "", fmt.Errorf("no free addresses in %s", subnet)
}

// ServerIP returns the first host address in the subnet (the WG server's tunnel IP).
func ServerIP(subnet string) (string, error) {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", fmt.Errorf("parse subnet %s: %w", subnet, err)
	}
	return prefix.Masked().Addr().Next().String(), nil
}
