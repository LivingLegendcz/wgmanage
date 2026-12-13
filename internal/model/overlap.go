package model

import (
	"fmt"
	"net/netip"
	"time"
)

// An address or network may be routed to only one tunnel. WireGuard does not
// refuse a duplicate: setting the same AllowedIPs on a second peer silently
// moves the route, and an overlapping network makes the more specific route
// win, so one of the tunnels stops working without any error. wgmanage
// therefore treats every overlap between active peers as a conflict.

// IPConflict describes an overlap of a peer's AllowedIPs with another peer.
type IPConflict struct {
	Prefix      netip.Prefix // the conflicting entry of this peer
	OtherPrefix netip.Prefix // the entry it overlaps
	OtherID     string       // ID of the other peer ("" for a peer not managed by wgmanage)
	OtherName   string
	// SameKey is set when the peer declares the public key of a peer that
	// wgmanage does not manage (a hand-configured kernel peer). Configuring
	// it would rewrite that peer, so it is never configured.
	SameKey bool
}

func (c IPConflict) Error() string {
	if c.SameKey {
		return fmt.Sprintf("public key belongs to peer %q, which is configured by hand and not managed by wgmanage", c.OtherName)
	}
	return fmt.Sprintf("AllowedIPs %s overlaps %s of peer %q", c.Prefix, c.OtherPrefix, c.OtherName)
}

// Overlap returns the first pair of overlapping entries of a and b.
func Overlap(a, b []netip.Prefix) (netip.Prefix, netip.Prefix, bool) {
	for _, x := range a {
		for _, y := range b {
			if x.Masked().Overlaps(y.Masked()) {
				return x, y, true
			}
		}
	}
	return netip.Prefix{}, netip.Prefix{}, false
}

// ConflictFor reports whether p would overlap any other active peer of the
// interface (the peer itself, matched by ID, is skipped). Use it before a
// peer is enabled or its AllowedIPs change.
func (iface *Interface) ConflictFor(p Peer, now time.Time) *IPConflict {
	mine := p.AllowedPrefixes()
	for _, o := range iface.Peers {
		if o.ID == p.ID || !o.Active(now) {
			continue
		}
		if x, y, ok := Overlap(mine, o.AllowedPrefixes()); ok {
			return &IPConflict{Prefix: x, OtherPrefix: y, OtherID: o.ID, OtherName: o.Name}
		}
	}
	return nil
}

// IPConflicts returns the active peers that overlap an earlier active peer
// (order of peers.yaml), keyed by peer ID. The earlier peer keeps its routes;
// the later one must not be configured in the kernel, otherwise it would take
// them over. foreign are peers wgmanage does not manage (hand-written [Peer]
// sections of the root-owned wg0.conf, seen in the kernel): they always win.
// A peer that declares the public key of a foreign peer is a conflict too:
// configuring it would rewrite the foreign peer's AllowedIPs and PSK.
// Only reachable through a hand-edited peers.yaml or an import: the API and
// CLI refuse to create such a state.
func (iface *Interface) IPConflicts(now time.Time, foreign ...Peer) map[string]IPConflict {
	out := map[string]IPConflict{}
	foreignKeys := make(map[string]string, len(foreign))
	for _, o := range foreign {
		if o.PublicKey != "" {
			foreignKeys[o.PublicKey] = o.Name
		}
	}
	kept := append([]Peer(nil), foreign...)
	for _, p := range iface.Peers {
		if !p.Active(now) {
			continue
		}
		if name, ok := foreignKeys[p.PublicKey]; ok {
			out[p.ID] = IPConflict{OtherName: name, SameKey: true}
			continue
		}
		mine := p.AllowedPrefixes()
		conflict := false
		for _, o := range kept {
			if x, y, ok := Overlap(mine, o.AllowedPrefixes()); ok {
				out[p.ID] = IPConflict{Prefix: x, OtherPrefix: y, OtherID: o.ID, OtherName: o.Name}
				conflict = true
				break
			}
		}
		if !conflict {
			kept = append(kept, p)
		}
	}
	return out
}
