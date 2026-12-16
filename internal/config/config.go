package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"
	"github.com/LivingLegendcz/wgmanage/internal/i18n"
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
	InsecureHTTP bool `toml:"insecure_http"`
	// TrustedProxies lists reverse proxies (CIDRs or addresses) in front of
	// wgmanage. Only for requests from them is X-Forwarded-For used to find
	// the client IP (rate limits, allowlist, logs for fail2ban). Empty = no
	// proxy: the TCP peer is the client and forwarding headers are ignored.
	TrustedProxies []string `toml:"trusted_proxies"`
	DataDir        string   `toml:"data_dir"`
	MasterSecret   string   `toml:"master_secret"`
	// Language is the default language (en, cs, pl, es, zh) of the public
	// claim pages, of the e-mail and Threema messages and of the comments
	// in generated client configs. The admin UI has its own switcher.
	Language string `toml:"language"`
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
	// IdleDays marks an active peer as idle when it has not connected for
	// this many days (or never connected since it was created). 0 = off.
	IdleDays int `toml:"idle_days"`
	// IdleAction is what happens to an idle peer: "mark" (shown in the web
	// UI and CLI only) or "disable" (also disabled, like an expired peer).
	IdleAction string `toml:"idle_action"`
}

// IdleAfter returns idle_days as a duration (0 = idle detection off).
func (w WGConfig) IdleAfter() time.Duration {
	return time.Duration(w.IdleDays) * 24 * time.Hour
}

// IdleDisable reports whether idle peers are disabled automatically.
func (w WGConfig) IdleDisable() bool { return w.IdleDays > 0 && w.IdleAction == "disable" }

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
	// STARTTLS = false allows an unencrypted connection to a remote relay
	// (e.g. internal relay on port 25). Omitted/true: TLS is mandatory
	// (implicit TLS on port 465, STARTTLS otherwise); a relay on localhost
	// may always be used without TLS.
	STARTTLS *bool `toml:"starttls"`
	// AttachConfig attaches the .conf file and QR code (containing the
	// client's private key) to the e-mail. Off by default: only the one-time
	// claim link is sent, so the private key does not stay in mailboxes.
	AttachConfig bool `toml:"attach_config"`
}

type ThreemaConfig struct {
	GatewayID string `toml:"gateway_id"` // starts with *, e.g. "*MYGATE1"
	APISecret string `toml:"api_secret"`
	// PrivateKey (64 hex characters) of an end-to-end gateway ID. When set,
	// messages are sent with send_e2e and the gateway operator cannot read
	// the claim link. Empty = send_simple (operator can read the link).
	PrivateKey string `toml:"private_key"`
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
	if err := checkSecret("server.master_secret", c.Server.MasterSecret, "wgmanage apikey generate-secret"); err != nil {
		return err
	}
	if err := checkSecret("auth.api_key", c.Auth.APIKey, "wgmanage apikey generate"); err != nil {
		return err
	}
	if c.Threema.PrivateKey != "" {
		k := strings.TrimPrefix(strings.TrimSpace(c.Threema.PrivateKey), "private:")
		if b, err := hex.DecodeString(k); err != nil || len(b) != 32 {
			return fmt.Errorf("threema.private_key must be 64 hex characters")
		}
	}
	if c.Server.Language != "" {
		if _, ok := i18n.Parse(c.Server.Language); !ok {
			return fmt.Errorf("server.language must be one of %s, got %q", i18n.Codes(), c.Server.Language)
		}
	}
	if d, err := time.ParseDuration(c.WG.DefaultTokenTTL); err != nil || d < time.Hour || d > 30*24*time.Hour {
		return fmt.Errorf("wireguard.default_token_ttl must be a duration between 1h and 720h, got %q", c.WG.DefaultTokenTTL)
	}
	if d, err := time.ParseDuration(c.WG.MonitorInterval); err != nil || d < time.Second {
		return fmt.Errorf("wireguard.monitor_interval must be a duration of at least 1s, got %q", c.WG.MonitorInterval)
	}
	if c.WG.IdleDays < 0 || c.WG.IdleDays > 3650 {
		return fmt.Errorf("wireguard.idle_days must be between 0 (off) and 3650, got %d", c.WG.IdleDays)
	}
	switch c.WG.IdleAction {
	case "", "mark", "disable":
	default:
		return fmt.Errorf(`wireguard.idle_action must be "mark" or "disable", got %q`, c.WG.IdleAction)
	}
	if c.Server.InsecureHTTP && c.Server.Domain == "" && c.Server.ListenPublic != "" && !loopbackAddr(c.Server.ListenPublic) {
		return fmt.Errorf("server.insecure_http cannot be combined with a public listen_public: claim links would send private keys unencrypted over the internet")
	}
	for _, v := range c.Server.TrustedProxies {
		if _, err := netip.ParsePrefix(strings.TrimSpace(v)); err != nil {
			if _, err := netip.ParseAddr(strings.TrimSpace(v)); err != nil {
				return fmt.Errorf("server.trusted_proxies: %q is not an address or CIDR", v)
			}
		}
	}
	if c.WG.NATInterface != "" {
		if err := validate.InterfaceName(c.WG.NATInterface); err != nil {
			return fmt.Errorf("wireguard.nat_interface: %w", err)
		}
	}
	return nil
}

// loopbackAddr reports whether a listen address is bound to loopback only.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// MinSecretDistinct is the minimum number of distinct characters in a secret:
// rejects placeholders like 32× "a" or a run of spaces.
const MinSecretDistinct = 10

func checkSecret(name, v, gen string) error {
	if len(v) < MinSecretLen {
		return fmt.Errorf("%s is required and must be at least %d characters (generate with: %s)", name, MinSecretLen, gen)
	}
	distinct := map[rune]bool{}
	for _, r := range v {
		if unicode.IsSpace(r) {
			return fmt.Errorf("%s must not contain whitespace (generate with: %s)", name, gen)
		}
		distinct[r] = true
	}
	if len(distinct) < MinSecretDistinct {
		return fmt.Errorf("%s looks like a placeholder (fewer than %d distinct characters); generate a random one with: %s", name, MinSecretDistinct, gen)
	}
	return nil
}

func defaults() *Config {
	return &Config{
		Server: ServerConfig{
			ListenHTTP:  ":80",
			ListenHTTPS: "10.10.0.1:443",
			DataDir:     "/var/lib/wgmanage",
			Language:    "en",
		},
		WG: WGConfig{
			ConfigDir:       "/etc/wireguard",
			MonitorInterval: "30s",
			DefaultTokenTTL: "24h",
			IdleDays:        60,
			IdleAction:      "mark",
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
