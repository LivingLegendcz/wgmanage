package config

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// DetectPublicIP tries to determine the server's public IP via external services.
// Queries all services in parallel and returns the first valid IP within 4 seconds.
// Returns empty string on failure.
func DetectPublicIP() string {
	services := []string{
		"https://api.ipify.org",
		"https://ifconfig.me/ip",
		"https://icanhazip.com",
	}

	type result struct {
		ip string
	}
	ch := make(chan result, len(services))

	client := &http.Client{Timeout: 4 * time.Second}
	for _, url := range services {
		url := url
		go func() {
			resp, err := client.Get(url)
			if err != nil {
				ch <- result{}
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
			resp.Body.Close()
			if err != nil {
				ch <- result{}
				return
			}
			ip := strings.TrimSpace(string(body))
			if net.ParseIP(ip) == nil {
				ch <- result{}
				return
			}
			ch <- result{ip: ip}
		}()
	}

	timeout := time.After(4 * time.Second)
	for range services {
		select {
		case r := <-ch:
			if r.ip != "" {
				return r.ip
			}
		case <-timeout:
			return ""
		}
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
		slog.Info("detected public IP", "ip", ip)
	} else {
		slog.Warn("could not detect public IP — claim URLs will use request host")
	}
}
