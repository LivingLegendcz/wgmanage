// Package tls runs the HTTP(S) listeners of wgmanage: Let's Encrypt when a
// domain is configured, a persistent self-signed certificate otherwise, and
// plain HTTP only when explicitly allowed (development).
//
// All servers have read/write/idle timeouts and shut down gracefully when the
// context is cancelled (SIGTERM/SIGINT).
package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/caddyserver/certmagic"
)

// Listener is one address with the handler served on it.
type Listener struct {
	Addr    string
	Handler http.Handler
}

// Options configure Run.
type Options struct {
	Domain          string
	ACMEEmail       string
	DataDir         string
	ListenHTTP      string // ACME HTTP-01 challenge + redirect (domain mode only)
	InsecureHTTP    bool   // no domain: serve plain HTTP instead of self-signed TLS
	SelfSignedHosts []string
	Listeners       []Listener
}

// ShutdownTimeout bounds graceful shutdown of in-flight requests.
const ShutdownTimeout = 10 * time.Second

// NewServer returns an http.Server with timeouts that protect against
// slowloris-style resource exhaustion.
func NewServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// Run starts all listeners and blocks until ctx is cancelled (graceful
// shutdown, returns nil) or a listener fails (returns the error).
func Run(ctx context.Context, o Options) error {
	var tlsCfg *tls.Config
	type srv struct {
		s  *http.Server
		ln net.Listener
	}
	var servers []srv

	switch {
	case o.Domain != "":
		certmagic.DefaultACME.Agreed = true
		certmagic.DefaultACME.Email = o.ACMEEmail
		certmagic.DefaultACME.CA = certmagic.LetsEncryptProductionCA
		certmagic.Default.Storage = &certmagic.FileStorage{Path: filepath.Join(o.DataDir, "certs")}
		cm := certmagic.NewDefault()
		if err := cm.ManageSync(ctx, []string{o.Domain}); err != nil {
			return err
		}
		tlsCfg = cm.TLSConfig()
		tlsCfg.NextProtos = append([]string{"h2", "http/1.1"}, tlsCfg.NextProtos...)

		redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+o.Domain+r.URL.RequestURI(), http.StatusMovedPermanently)
		})
		ln, err := net.Listen("tcp", o.ListenHTTP)
		if err != nil {
			return fmt.Errorf("listen %s: %w", o.ListenHTTP, err)
		}
		servers = append(servers, srv{NewServer(certmagic.DefaultACME.HTTPChallengeHandler(redirect)), ln})
	case !o.InsecureHTTP:
		cert, fp, err := LoadOrCreateSelfSigned(filepath.Join(o.DataDir, "certs"), o.SelfSignedHosts)
		if err != nil {
			return fmt.Errorf("self-signed certificate: %w", err)
		}
		slog.Warn("no domain configured — using a self-signed certificate; verify its fingerprint in the browser", "sha256", fp)
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	default:
		slog.Warn("insecure_http = true — API key and private keys are sent UNENCRYPTED; use only for local development")
	}

	for _, l := range o.Listeners {
		ln, err := net.Listen("tcp", l.Addr)
		if err != nil {
			for _, s := range servers {
				s.ln.Close()
			}
			return fmt.Errorf("listen %s: %w", l.Addr, err)
		}
		if tlsCfg != nil {
			ln = tls.NewListener(ln, tlsCfg)
		}
		servers = append(servers, srv{NewServer(l.Handler), ln})
		slog.Info("listening", "addr", l.Addr, "tls", tlsCfg != nil)
	}

	errCh := make(chan error, len(servers))
	for _, s := range servers {
		go func(s srv) {
			if err := s.s.Serve(s.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}(s)
	}

	var runErr error
	select {
	case <-ctx.Done():
		slog.Info("shutting down HTTP servers")
	case runErr = <-errCh:
	}

	shCtx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	for _, s := range servers {
		if err := s.s.Shutdown(shCtx); err != nil {
			slog.Warn("http shutdown", "err", err)
		}
	}
	return runErr
}
