package tls

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"path/filepath"

	"github.com/caddyserver/certmagic"
)

// ServeTLS starts HTTPS using Let's Encrypt certificates.
// It also starts an HTTP redirect/challenge server on listenHTTP.
func ServeTLS(domain, listenHTTP, listenHTTPS, dataDir, email string, handler http.Handler) error {
	certmagic.DefaultACME.Agreed = true
	certmagic.DefaultACME.Email = email
	certmagic.DefaultACME.CA = certmagic.LetsEncryptProductionCA
	certmagic.Default.Storage = &certmagic.FileStorage{
		Path: filepath.Join(dataDir, "certs"),
	}

	cfg := certmagic.NewDefault()
	if err := cfg.ManageSync(context.Background(), []string{domain}); err != nil {
		return err
	}

	// HTTP-01 challenge handler + redirect to HTTPS
	go func() {
		redirectHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+domain+r.RequestURI, http.StatusMovedPermanently)
		})
		wrapped := certmagic.DefaultACME.HTTPChallengeHandler(redirectHandler)
		_ = http.ListenAndServe(listenHTTP, wrapped)
	}()

	tlsCfg := cfg.TLSConfig()
	tlsCfg.NextProtos = append([]string{"h2", "http/1.1"}, tlsCfg.NextProtos...)

	ln, err := tls.Listen("tcp", listenHTTPS, tlsCfg)
	if err != nil {
		return err
	}
	return http.Serve(ln, handler)
}

// ServeHTTP starts a plain HTTP server (for development without a domain).
func ServeHTTP(listen string, handler http.Handler) error {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	return http.Serve(ln, handler)
}
