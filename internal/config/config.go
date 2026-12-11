package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
)

// MinSecretLen is the minimum length of api_key and master_secret.
// `wgmanage apikey generate[-secret]` produces 64 hex characters.
const MinSecretLen = 32

type Config struct {
	Server  ServerConfig  `toml:"server"`
	Auth    AuthConfig    `toml:"auth"`
	WG      WGConfig      `toml:"wireguard"`
	SMTP    SMTPConfig    `toml:"smtp"`
	Threema ThreemaConfig `toml:"threema"`
	Log     LogConfig     `toml:"log"`
}

type ServerConfig struct {
	Domain      string `toml:"domain"`
	PublicIP    string `toml:"public_ip"` // optional override; auto-detected if empty and domain not set
	ACMEEmail   string `toml:"acme_email"`
	ListenHTTP  string `toml:"listen_http"`
	ListenHTTPS string `toml:"listen_https"`
	// ListenPublic is an optional second listener that serves ONLY the public
	// claim pages (/claim/*). Use it when listen_https is bound to the VPN
	// address: new users who do not have the VPN yet must be able to open
	// their claim link. Example: ":443" or "203.0.113.10:8443".
	ListenPublic string `toml:"listen_public"`
	// InsecureHTTP serves plain HTTP when no domain is configured. By default
	// a self-signed certificate is used instead, because API keys and private
	// keys must never travel unencrypted. Only for local development.
	InsecureHTTP bool   `toml:"insecure_http"`
	DataDir      string `toml:"data_dir"`
	MasterSecret string `toml:"master_secret"`
}

// PublicHost returns the best available public address for this server.
// Priority: Domain > PublicIP > auto-detected public IP.
func (s *ServerConfig) PublicHost() string {
	if s.Domain != "" {
		return s.Domain
	}
	if s.PublicIP != "" {
		return s.PublicIP
	}
	return ""
}

type AuthConfig struct {
	APIKey            string   `toml:"api_key"`
	AllowedAdminCIDRs []string `toml:"allowed_admin_cidrs"`
}

type WGConfig struct {
	ConfigDir       string `toml:"config_dir"`
	MonitorInterval string `toml:"monitor_interval"`
	DefaultTokenTTL string `toml:"default_token_ttl"`
	// NATInterface is the outgoing network interface used for MASQUERADE in a
	// newly generated server config (e.g. "eth0", "ens3"). Empty = no NAT rules
	// are generated. An existing [Interface] section is never rewritten.
	NATInterface string `toml:"nat_interface"`
}

// TokenTTL returns the parsed default_token_ttl (validated in Load).
func (w WGConfig) TokenTTL() time.Duration {
	d, err := time.ParseDuration(w.DefaultTokenTTL)
	if err != nil || d <= 0 {
		return 24 * time.Hour
	}
	return d
}

// Monitor returns the parsed monitor_interval (validated in Load).
func (w WGConfig) Monitor() time.Duration {
	d, err := time.ParseDuration(w.MonitorInterval)
	if err != nil || d <= 0 {
		return 30 * time.Second
	}
	return d
}

type SMTPConfig struct {
	Host     string `toml:"host"`
	Port     int    `toml:"port"`
	User     string `toml:"user"`
	Password string `toml:"password"`
	From     string `toml:"from"`
	STARTTLS bool   `toml:"starttls"`
	// AttachConfig attaches the .conf file and QR code (containing the
	// client's private key) to the e-mail. Off by default: only the one-time
	// claim link is sent, so the private key does not stay in mailboxes.
	AttachConfig bool `toml:"attach_config"`
}

type ThreemaConfig struct {
	GatewayID string `toml:"gateway_id"` // starts with *, e.g. "*MYGATE1"
	APISecret string `toml:"api_secret"`
}

type LogConfig struct {
	Level  string `toml:"level"`
	Format string `toml:"format"`
}

// Load reads and validates the configuration file. A missing file is an
// error: silently falling back to defaults would mean an empty API key and an
// empty encryption secret.
func Load(path string) (*Config, error) {
	cfg := defaults()
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("config file %s: %w", path, err)
	}
	if _, err := toml.DecodeFile(path, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// Validate checks required fields and value formats.
func (c *Config) Validate() error {
	if len(c.Server.MasterSecret) < MinSecretLen {
		return fmt.Errorf("server.master_secret is required and must be at least %d characters (generate with: wgmanage apikey generate-secret)", MinSecretLen)
	}
	if len(c.Auth.APIKey) < MinSecretLen {
		return fmt.Errorf("auth.api_key is required and must be at least %d characters (generate with: wgmanage apikey generate)", MinSecretLen)
	}
	if d, err := time.ParseDuration(c.WG.DefaultTokenTTL); err != nil || d < time.Hour || d > 30*24*time.Hour {
		return fmt.Errorf("wireguard.default_token_ttl must be a duration between 1h and 720h, got %q", c.WG.DefaultTokenTTL)
	}
	if d, err := time.ParseDuration(c.WG.MonitorInterval); err != nil || d < time.Second {
		return fmt.Errorf("wireguard.monitor_interval must be a duration of at least 1s, got %q", c.WG.MonitorInterval)
	}
	if c.WG.NATInterface != "" {
		if err := validate.InterfaceName(c.WG.NATInterface); err != nil {
			return fmt.Errorf("wireguard.nat_interface: %w", err)
		}
	}
	return nil
}

func defaults() *Config {
	return &Config{
		Server: ServerConfig{
			ListenHTTP:  ":80",
			ListenHTTPS: "10.10.0.1:443",
			DataDir:     "/var/lib/wgmanage",
		},
		WG: WGConfig{
			ConfigDir:       "/etc/wireguard",
			MonitorInterval: "30s",
			DefaultTokenTTL: "24h",
		},
		Log: LogConfig{
			Level:  "info",
			Format: "json",
		},
	}
}

func GenerateSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
