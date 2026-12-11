package config

import (
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

var publicIPServices = []string{
	"https://api.ipify.org",
	"https://ifconfig.me/ip",
	"https://icanhazip.com",
}

// DetectPublicIP determines the server's public IP via external services.
// The address ends up in claim links and WireGuard endpoints, so a single
// (possibly compromised or lying) service is not trusted: at least two
// services must return the same address. Returns "" otherwise.
func DetectPublicIP() string {
	return detectPublicIP(&http.Client{Timeout: 4 * time.Second}, publicIPServices, 2, 5*time.Second)
}

func detectPublicIP(client *http.Client, services []string, quorum int, timeout time.Duration) string {
	ch := make(chan string, len(services))
	for _, url := range services {
		go func() {
			resp, err := client.Get(url)
			if err != nil {
				ch <- ""
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK {
				ch <- ""
				return
			}
			a, err := netip.ParseAddr(strings.TrimSpace(string(body)))
			if err != nil || a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() {
				ch <- ""
				return
			}
			ch <- a.Unmap().String()
		}()
	}

	votes := map[string]int{}
	deadline := time.After(timeout)
	for range services {
		select {
		case ip := <-ch:
			if ip == "" {
				continue
			}
			votes[ip]++
			if votes[ip] >= quorum {
				return ip
			}
		case <-deadline:
			return ""
		}
	}
	if len(votes) > 0 {
		slog.Warn("public IP services disagree or too few answered — set server.public_ip explicitly", "answers", votes)
	}
	return ""
}

// ResolvePublicHost fills in PublicIP via auto-detection if neither Domain nor PublicIP is configured.
func ResolvePublicHost(cfg *ServerConfig) {
	if cfg.Domain != "" || cfg.PublicIP != "" {
		return
	}
	slog.Info("no domain or public_ip configured, detecting public IP...")
	ip := DetectPublicIP()
	if ip != "" {
		cfg.PublicIP = ip
		slog.Info("detected public IP (confirmed by two services)", "ip", ip)
	} else {
		slog.Warn("could not detect public IP — set server.public_ip; claim URLs will use the request host")
	}
}
