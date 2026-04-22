package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/BurntSushi/toml"
)

type Config struct {
	Server   ServerConfig   `toml:"server"`
	Auth     AuthConfig     `toml:"auth"`
	WG       WGConfig       `toml:"wireguard"`
	SMTP     SMTPConfig     `toml:"smtp"`
	Threema  ThreemaConfig  `toml:"threema"`
	Log      LogConfig      `toml:"log"`
}

type ServerConfig struct {
	Domain       string `toml:"domain"`
	PublicIP     string `toml:"public_ip"`   // optional override; auto-detected if empty and domain not set
	ACMEEmail    string `toml:"acme_email"`
	ListenHTTP   string `toml:"listen_http"`
	ListenHTTPS  string `toml:"listen_https"`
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
	APIKey           string   `toml:"api_key"`
	AllowedAdminCIDRs []string `toml:"allowed_admin_cidrs"`
}

type WGConfig struct {
	ConfigDir       string `toml:"config_dir"`
	MonitorInterval string `toml:"monitor_interval"`
	DefaultTokenTTL string `toml:"default_token_ttl"`
}

type SMTPConfig struct {
	Host     string `toml:"host"`
	Port     int    `toml:"port"`
	User     string `toml:"user"`
	Password string `toml:"password"`
	From     string `toml:"from"`
	STARTTLS bool   `toml:"starttls"`
}

type ThreemaConfig struct {
	GatewayID string `toml:"gateway_id"` // starts with *, e.g. "*MYGATE1"
	APISecret  string `toml:"api_secret"`
}

type LogConfig struct {
	Level  string `toml:"level"`
	Format string `toml:"format"`
}

func Load(path string) (*Config, error) {
	cfg := defaults()
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return cfg, nil
	}
	if _, err := toml.DecodeFile(path, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Server.MasterSecret == "" {
		return nil, fmt.Errorf("server.master_secret is required (generate with: wgmanage apikey generate-secret)")
	}
	return cfg, nil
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
