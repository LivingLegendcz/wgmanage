package wg

import (
	"fmt"
	"net/netip"
)

// ServerIP returns the first host address in the subnet (the WG server's tunnel IP).
func ServerIP(subnet string) (string, error) {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", fmt.Errorf("parse subnet %s: %w", subnet, err)
	}
	return prefix.Masked().Addr().Next().String(), nil
}
