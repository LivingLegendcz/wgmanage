package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// routeInterface asks the kernel which interface a packet to dst leaves
// through (like `ip route get`).
func routeInterface(dst netip.Addr) (string, error) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return "", err
	}
	defer c.Close()
	fam, bits := byte(unix.AF_INET), byte(32)
	if dst.Is6() {
		fam, bits = unix.AF_INET6, 128
	}
	ae := netlink.NewAttributeEncoder()
	ae.Bytes(unix.RTA_DST, dst.AsSlice())
	attrs, err := ae.Encode()
	if err != nil {
		return "", err
	}
	// struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags (u32)
	body := append([]byte{fam, bits, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, attrs...)
	msgs, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETROUTE, Flags: netlink.Request},
		Data:   body,
	})
	if err != nil {
		return "", err
	}
	for _, m := range msgs {
		if len(m.Data) < 12 {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[12:])
		if err != nil {
			return "", err
		}
		for ad.Next() {
			if ad.Type() == unix.RTA_OIF {
				idx := ad.Uint32() // checks the length, sets ad.Err
				if err := ad.Err(); err != nil {
					return "", err
				}
				ifc, err := net.InterfaceByIndex(int(idx))
				if err != nil {
					return "", err
				}
				return ifc.Name, nil
			}
		}
		if err := ad.Err(); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("no route to %s", dst)
}

// interfaceAddrs returns the addresses assigned to the interface.
func interfaceAddrs(name string) []netip.Addr {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// errNotBound: the socket could not be bound to the interface.
var errNotBound = errors.New("cannot bind to the interface")

// dialBound connects to addr through iface only: the socket is bound to the
// interface, so a route that changes after the check cannot send it
// elsewhere.
func dialBound(ctx context.Context, iface string, addr netip.AddrPort) error {
	d := net.Dialer{Timeout: probeTimeout, KeepAlive: -1, Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		if serr != nil {
			return fmt.Errorf("%w %s: %w", errNotBound, iface, serr)
		}
		return nil
	}}
	c, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return err
	}
	return c.Close()
}
