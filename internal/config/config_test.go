package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

var (
	goodSecret = "412e7967dbac39cd0dab75e53c1eaef9e40d79103be0250ff716b535909afe2e"
	goodKey    = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

func TestLoadMissingFileIsError(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.toml")); err == nil {
		t.Fatal("missing config file must be an error, not silent defaults")
	}
}

func TestLoadRequiresSecrets(t *testing.T) {
	cases := map[string]string{
		"empty api_key":         "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"\"\n",
		"short api_key":         "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"short\"\n",
		"empty master_secret":   "[server]\nmaster_secret = \"\"\n[auth]\napi_key = \"" + goodKey + "\"\n",
		"short master_secret":   "[server]\nmaster_secret = \"x\"\n[auth]\napi_key = \"" + goodKey + "\"\n",
		"bad token ttl":         "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n[wireguard]\ndefault_token_ttl = \"-5h\"\n",
		"bad monitor interval":  "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n[wireguard]\nmonitor_interval = \"often\"\n",
		"bad nat iface":         "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n[wireguard]\nnat_interface = \"eth0; rm -rf /\"\n",
		"placeholder api_key":   "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + strings.Repeat("a", 40) + "\"\n",
		"spaces master_secret":  "[server]\nmaster_secret = \"" + strings.Repeat(" ", 40) + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n",
		"bad idle days":         "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n[wireguard]\nidle_days = -1\n",
		"bad idle action":       "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n[wireguard]\nidle_action = \"delete\"\n",
		"bad trusted proxy":     "[server]\nmaster_secret = \"" + goodSecret + "\"\ntrusted_proxies = [\"proxy.local\"]\n[auth]\napi_key = \"" + goodKey + "\"\n",
		"insecure public claim": "[server]\nmaster_secret = \"" + goodSecret + "\"\ninsecure_http = true\nlisten_public = \":8080\"\n[auth]\napi_key = \"" + goodKey + "\"\n",
		"bad threema key":       "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n[threema]\nprivate_key = \"xyz\"\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeCfg(t, body)); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestLoadValid(t *testing.T) {
	cfg, err := Load(writeCfg(t, "[server]\nmaster_secret = \""+goodSecret+"\"\n[auth]\napi_key = \""+goodKey+"\"\n[wireguard]\ndefault_token_ttl = \"48h\"\nnat_interface = \"ens3\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(writeCfg(t, "[server]\nmaster_secret = \""+goodSecret+"\"\ntrusted_proxies = [\"127.0.0.1\", \"10.0.0.0/8\", \"::1\"]\n[auth]\napi_key = \""+goodKey+"\"\n")); err != nil {
		t.Errorf("trusted_proxies: %v", err)
	}
	if cfg.WG.TokenTTL() != 48*time.Hour {
		t.Errorf("TokenTTL = %s", cfg.WG.TokenTTL())
	}
	if cfg.WG.Monitor() != 30*time.Second {
		t.Errorf("Monitor = %s", cfg.WG.Monitor())
	}
	if cfg.WG.IdleAfter() != 60*24*time.Hour || cfg.WG.IdleDisable() {
		t.Errorf("idle defaults: %s disable=%v", cfg.WG.IdleAfter(), cfg.WG.IdleDisable())
	}
	cfg, err = Load(writeCfg(t, "[server]\nmaster_secret = \""+goodSecret+"\"\n[auth]\napi_key = \""+goodKey+"\"\n[wireguard]\nidle_days = 0\nidle_action = \"disable\"\n"))
	if err != nil || cfg.WG.IdleAfter() != 0 || cfg.WG.IdleDisable() {
		t.Errorf("idle off: %v %s disable=%v", err, cfg.WG.IdleAfter(), cfg.WG.IdleDisable())
	}
}
