package model

import "time"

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

type Token struct {
	ID        string    `yaml:"id"         json:"id"`
	PeerID    string    `yaml:"peer_id"    json:"peer_id"`
	Token     string    `yaml:"token"      json:"token"`
	ExpiresAt time.Time `yaml:"expires_at" json:"expires_at"`
	Used      bool      `yaml:"used"       json:"used"`
}

type DeliveryChannel string

const (
	DeliveryLink     DeliveryChannel = "link"
	DeliveryEmail    DeliveryChannel = "email"
	DeliveryThreema  DeliveryChannel = "threema"
	DeliveryQR       DeliveryChannel = "qr"
)
