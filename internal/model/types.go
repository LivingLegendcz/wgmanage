package model

import (
	"net/netip"
	"strings"
	"time"
)

type Interface struct {
	Name       string `yaml:"name"             json:"name"`
	Subnet     string `yaml:"subnet"            json:"subnet"`
	ListenPort int    `yaml:"listen_port"       json:"listen_port"`
	Endpoint   string `yaml:"endpoint"          json:"endpoint"`
	DNS        string `yaml:"dns,omitempty"     json:"dns,omitempty"`
	// Address is the server's own tunnel address with prefix length
	// (e.g. "10.10.0.254/24"), taken from an imported [Interface]. Empty =
	// first host of Subnet. The allocator never hands it out to a client.
	Address         string `yaml:"address,omitempty" json:"address,omitempty"`
	ServerPublicKey string `yaml:"server_public_key,omitempty" json:"server_public_key,omitempty"`
	Peers           []Peer `yaml:"peers"             json:"peers"`
}

type Peer struct {
	ID         string     `yaml:"id"                    json:"id"`
	Name       string     `yaml:"name"                  json:"name"`
	PublicKey  string     `yaml:"public_key"            json:"public_key"`
	AllowedIPs string     `yaml:"allowed_ips"           json:"allowed_ips"`
	Enabled    bool       `yaml:"enabled"               json:"enabled"`
	ExpiresAt  *time.Time `yaml:"expires_at,omitempty"  json:"expires_at"`
	CreatedAt  time.Time  `yaml:"created_at"            json:"created_at"`
	Notes      string     `yaml:"notes,omitempty"       json:"notes,omitempty"`
	// Endpoint and PersistentKeepalive of the peer as seen from the server
	// (site-to-site peers). Empty/0 for ordinary road-warrior clients.
	Endpoint            string `yaml:"endpoint,omitempty"             json:"endpoint,omitempty"`
	PersistentKeepalive int    `yaml:"persistent_keepalive,omitempty" json:"persistent_keepalive,omitempty"`
}

// Expired reports whether the peer's expiry is in the past.
func (p Peer) Expired(now time.Time) bool {
	return p.ExpiresAt != nil && !now.Before(*p.ExpiresAt)
}

// Active reports whether the peer may connect: enabled and not expired.
// Every place that decides about access (kernel, server peer file, claim
// links) must use this instead of Enabled alone.
func (p Peer) Active(now time.Time) bool { return p.Enabled && !p.Expired(now) }

type Secret struct {
	PrivateKey   string `yaml:"private_key"`
	PresharedKey string `yaml:"preshared_key,omitempty"`
}

// Token is a one-time claim link. Only the SHA-256 hash of the secret token
// is stored; the plaintext token exists only in the issued URL.
type Token struct {
	ID        string    `yaml:"id"              json:"id"`
	PeerID    string    `yaml:"peer_id"         json:"peer_id"`
	Hash      string    `yaml:"hash,omitempty"  json:"-"`
	Token     string    `yaml:"token,omitempty" json:"-"` // legacy plaintext (pre-hash tokens.yaml); never written anymore
	ExpiresAt time.Time `yaml:"expires_at"      json:"expires_at"`
	Used      bool      `yaml:"used"            json:"used"`
}

// PrimaryAddr returns the peer's own tunnel address (first entry of
// AllowedIPs, e.g. "10.10.0.5/32"). Further entries are routed networks.
func (p Peer) PrimaryAddr() string {
	first, _, _ := strings.Cut(p.AllowedIPs, ",")
	return strings.TrimSpace(first)
}

// AllowedPrefixes returns the parsed AllowedIPs entries (invalid ones skipped).
func (p Peer) AllowedPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, part := range strings.Split(p.AllowedIPs, ",") {
		if pr, err := netip.ParsePrefix(strings.TrimSpace(part)); err == nil {
			out = append(out, pr)
		}
	}
	return out
}

// PrimaryAddrIn returns the peer's tunnel address: the first AllowedIPs entry
// that lies inside subnet (kernel order of AllowedIPs is arbitrary for
// imported peers), falling back to PrimaryAddr.
func (p Peer) PrimaryAddrIn(subnet string) string {
	sn, err := netip.ParsePrefix(subnet)
	if err == nil {
		for _, pr := range p.AllowedPrefixes() {
			if sn.Contains(pr.Addr()) {
				return pr.String()
			}
		}
	}
	return p.PrimaryAddr()
}

// PrimaryIP returns PrimaryAddr without the prefix length.
func (p Peer) PrimaryIP() string {
	a := p.PrimaryAddr()
	if i := strings.IndexByte(a, '/'); i >= 0 {
		return a[:i]
	}
	return a
}
