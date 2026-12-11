package model

import (
	"strings"
	"time"
)

type Interface struct {
	Name            string `yaml:"name"             json:"name"`
	Subnet          string `yaml:"subnet"            json:"subnet"`
	ListenPort      int    `yaml:"listen_port"       json:"listen_port"`
	Endpoint        string `yaml:"endpoint"          json:"endpoint"`
	DNS             string `yaml:"dns,omitempty"     json:"dns,omitempty"`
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
}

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

// PrimaryIP returns PrimaryAddr without the prefix length.
func (p Peer) PrimaryIP() string {
	a := p.PrimaryAddr()
	if i := strings.IndexByte(a, '/'); i >= 0 {
		return a[:i]
	}
	return a
}
