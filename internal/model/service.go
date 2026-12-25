package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// DeviceTypes are the kinds of devices and services the overview knows. ""
// means not said.
var DeviceTypes = []string{"phone", "computer", "server", "router", "printer", "storage", "camera", "tv", "home", "web", "other"}

// ValidateDeviceType accepts "" and the entries of DeviceTypes.
func ValidateDeviceType(s string) error {
	if s == "" {
		return nil
	}
	for _, t := range DeviceTypes {
		if t == s {
			return nil
		}
	}
	return fmt.Errorf("unknown device type %q (allowed: %s)", s, strings.Join(DeviceTypes, ", "))
}

// Service is something that answers behind (or on) a peer. wgmanage cannot
// find it by itself: the address translation happens in the peer's router.
type Service struct {
	ID     string `yaml:"id"             json:"id"`
	Name   string `yaml:"name"           json:"name"`
	Type   string `yaml:"type,omitempty" json:"type,omitempty"`
	PeerID string `yaml:"peer_id"        json:"peer_id"`
	// Address inside the VPN; "" = the peer's own tunnel address.
	Address string `yaml:"address,omitempty" json:"address,omitempty"`
	// Port is the first TCP port; 0 = no port, the service is listed but not
	// checked. MorePorts are the others. They are stored apart so that files
	// written before a service could have more ports stay valid, and older
	// versions can still read new files. Use Ports and SetPorts.
	Port      uint16   `yaml:"port,omitempty"       json:"port,omitempty"`
	MorePorts []uint16 `yaml:"more_ports,omitempty" json:"-"`
}

// Ports returns all TCP ports of the service, in the order they were given.
func (s Service) Ports() []uint16 {
	if s.Port == 0 {
		return []uint16{}
	}
	return append([]uint16{s.Port}, s.MorePorts...)
}

// SetPorts replaces the ports; a port given twice counts once.
func (s *Service) SetPorts(ports []int) error {
	var list []uint16
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port must be between 1 and 65535")
		}
		if !slices.Contains(list, uint16(p)) {
			list = append(list, uint16(p))
		}
	}
	if len(list) > MaxServicePorts {
		return fmt.Errorf("at most %d ports per service", MaxServicePorts)
	}
	s.Port, s.MorePorts = 0, nil
	if len(list) > 0 {
		s.Port = list[0]
	}
	if len(list) > 1 {
		s.MorePorts = list[1:]
	}
	return nil
}

// Limits of one interface. Each port is checked by a connection, so their
// total is limited too.
const (
	MaxServices     = 100
	MaxServicePorts = 20
	MaxPorts        = 200
)

// ValidateServiceName accepts any printable text of 1 to 64 characters.
func ValidateServiceName(s string) error {
	if strings.TrimSpace(s) == "" {
		return fmt.Errorf("name is required")
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > 64 {
		return fmt.Errorf("name must be 64 characters or fewer")
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("name contains an invalid character")
		}
	}
	return nil
}

// ServiceTarget returns the address of a service. It is always one that
// WireGuard routes to the service's peer, so a check can never connect to
// anything outside the VPN. A default route of a peer (0.0.0.0/0) does not
// count for that reason.
func (iface *Interface) ServiceTarget(s Service) (netip.Addr, error) {
	var peer *Peer
	for i := range iface.Peers {
		if iface.Peers[i].ID == s.PeerID {
			peer = &iface.Peers[i]
		}
	}
	if peer == nil {
		return netip.Addr{}, fmt.Errorf("peer not found")
	}
	if s.Address == "" {
		p, err := netip.ParsePrefix(peer.PrimaryAddrIn(iface.Subnet))
		if err != nil {
			return netip.Addr{}, fmt.Errorf("the peer has no address")
		}
		return p.Addr().Unmap(), nil
	}
	a, err := netip.ParseAddr(s.Address)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid address %q", s.Address)
	}
	a = a.Unmap()
	for _, p := range peer.AllowedPrefixes() {
		if p.Bits() > 0 && p.Contains(a) {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("address %s is not routed to this peer (its AllowedIPs: %s)", a, peer.AllowedIPs)
}

// ServerAddr returns the server's own address in the tunnel.
func (iface *Interface) ServerAddr() (netip.Addr, bool) {
	if p, err := netip.ParsePrefix(iface.Address); err == nil {
		return p.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(iface.Address); err == nil {
		return a.Unmap(), true
	}
	p, err := netip.ParsePrefix(iface.Subnet)
	if err != nil {
		return netip.Addr{}, false
	}
	return p.Masked().Addr().Next(), true
}

// UsesInternetViaVPN reports whether some active peer sends its internet
// traffic into the tunnel.
func (iface *Interface) UsesInternetViaVPN(now time.Time) bool {
	for i := range iface.Peers {
		if !iface.Peers[i].Active(now) {
			continue
		}
		switch iface.EffectiveRouteMode(&iface.Peers[i]) {
		case RouteFull, RouteFullNoKill, RouteFullLAN:
			return true
		}
	}
	return false
}
