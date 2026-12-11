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
	goodSecret = strings.Repeat("a", 64)
	goodKey    = strings.Repeat("b", 64)
)

func TestLoadMissingFileIsError(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.toml")); err == nil {
		t.Fatal("missing config file must be an error, not silent defaults")
	}
}

func TestLoadRequiresSecrets(t *testing.T) {
	cases := map[string]string{
		"empty api_key":        "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"\"\n",
		"short api_key":        "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"short\"\n",
		"empty master_secret":  "[server]\nmaster_secret = \"\"\n[auth]\napi_key = \"" + goodKey + "\"\n",
		"short master_secret":  "[server]\nmaster_secret = \"x\"\n[auth]\napi_key = \"" + goodKey + "\"\n",
		"bad token ttl":        "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n[wireguard]\ndefault_token_ttl = \"-5h\"\n",
		"bad monitor interval": "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n[wireguard]\nmonitor_interval = \"often\"\n",
		"bad nat iface":        "[server]\nmaster_secret = \"" + goodSecret + "\"\n[auth]\napi_key = \"" + goodKey + "\"\n[wireguard]\nnat_interface = \"eth0; rm -rf /\"\n",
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
	if cfg.WG.TokenTTL() != 48*time.Hour {
		t.Errorf("TokenTTL = %s", cfg.WG.TokenTTL())
	}
	if cfg.WG.Monitor() != 30*time.Second {
		t.Errorf("Monitor = %s", cfg.WG.Monitor())
	}
}
