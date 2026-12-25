package api

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"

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
				idx := int(binary.NativeEndian.Uint32(ad.Bytes()))
				ifc, err := net.InterfaceByIndex(idx)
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
