package tls

import (
	"net"
	"net/http"
	"net/netip"
)

// isWildcardHost reports whether host binds every address ("", 0.0.0.0, ::).
func isWildcardHost(host string) bool {
	if host == "" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsUnspecified()
}

// PlanListeners returns the listeners for the admin address (full handler)
// and the optional public address (claim pages only).
//
// Binding "10.10.0.1:443" and ":443" at the same time fails with "address
// already in use" on Linux. Cloud VMs behind NAT do not have their public IP
// on an interface, so ":443" is the only way to accept claim requests from
// the internet. In that case a single wildcard listener is used and each
// request is dispatched by the local address it arrived on: requests to the
// admin IP get the admin handler, all others only the public handler.
func PlanListeners(adminAddr string, admin http.Handler, publicAddr string, public http.Handler) []Listener {
	if publicAddr == "" || publicAddr == adminAddr {
		return []Listener{{Addr: adminAddr, Handler: admin}}
	}
	ah, ap, err1 := net.SplitHostPort(adminAddr)
	ph, pp, err2 := net.SplitHostPort(publicAddr)
	if err1 != nil || err2 != nil || ap != pp || isWildcardHost(ah) == isWildcardHost(ph) {
		return []Listener{{Addr: adminAddr, Handler: admin}, {Addr: publicAddr, Handler: public}}
	}
	if isWildcardHost(ph) {
		// Admin on a specific IP, public on all: dispatch by local IP.
		adminIP, err := netip.ParseAddr(ah)
		if err != nil { // admin host is a name — cannot compare, keep both
			return []Listener{{Addr: adminAddr, Handler: admin}, {Addr: publicAddr, Handler: public}}
		}
		return []Listener{{Addr: publicAddr, Handler: byLocalIP(adminIP, admin, public)}}
	}
	// Admin on all addresses, public on a specific IP.
	publicIP, err := netip.ParseAddr(ph)
	if err != nil {
		return []Listener{{Addr: adminAddr, Handler: admin}, {Addr: publicAddr, Handler: public}}
	}
	return []Listener{{Addr: adminAddr, Handler: byLocalIP(publicIP, public, admin)}}
}

// byLocalIP serves match for requests received on ip and other otherwise.
func byLocalIP(ip netip.Addr, match, other http.Handler) http.Handler {
	ip = ip.Unmap()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			if ap, err := netip.ParseAddrPort(la.String()); err == nil && ap.Addr().Unmap().WithZone("") == ip {
				match.ServeHTTP(w, r)
				return
			}
		}
		other.ServeHTTP(w, r)
	})
}
