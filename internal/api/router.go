package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

type Server struct {
	peers      *store.PeerStore
	secrets    *store.SecretStore
	tokens     *store.TokenStore
	mgr        wg.ManagerIface
	recon      *wg.Reconciler
	apiKey     string
	adminCIDRs []string
	wgCfgDir   string
	domain     string
	masterSecret string
	smtp         config.SMTPConfig
	threema      config.ThreemaConfig
}

func NewServer(
	peers *store.PeerStore,
	secrets *store.SecretStore,
	tokens *store.TokenStore,
	mgr wg.ManagerIface,
	recon *wg.Reconciler,
	apiKey string,
	adminCIDRs []string,
	wgCfgDir string,
	domain string,
	masterSecret string,
	smtp config.SMTPConfig,
	threema config.ThreemaConfig,
) *Server {
	return &Server{
		peers:        peers,
		secrets:      secrets,
		tokens:       tokens,
		mgr:          mgr,
		recon:        recon,
		apiKey:       apiKey,
		adminCIDRs:   adminCIDRs,
		wgCfgDir:     wgCfgDir,
		domain:       domain,
		masterSecret: masterSecret,
		smtp:         smtp,
		threema:      threema,
	}
}

func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()

	// Global middleware
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(requestLogger)
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)

	// Health check (no auth)
	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	// Public claim routes (rate-limited, no auth — token acts as credential)
	th := NewTokensHandler(s.peers, s.secrets, s.tokens, s.mgr, s.masterSecret, s.domain)
	r.With(RateLimit(20)).Route("/claim", func(r chi.Router) {
		r.Get("/{token}", th.ClaimPage)
		r.Get("/{token}/download", th.ClaimDownload)
		r.Get("/{token}/qr.png", th.ClaimQR)
	})

	// Admin API (IP allowlist + bearer auth)
	adminMiddleware := []func(http.Handler) http.Handler{
		IPAllowlist(s.adminCIDRs),
		RateLimit(200),
		BearerAuth(s.apiKey),
	}

	ih := NewInterfacesHandler(s.peers, s.secrets, s.mgr, s.wgCfgDir)
	ph := NewPeersHandler(s.peers, s.secrets, s.mgr, s.recon, s.wgCfgDir)
	sh := NewSendHandler(s.peers, s.secrets, s.tokens, s.mgr, s.smtp, s.threema, s.domain, s.masterSecret)

	r.With(adminMiddleware...).Route("/api/v1", func(r chi.Router) {
		r.Get("/interfaces", ih.List)
		r.Post("/interfaces", ih.Add)
		r.Get("/interfaces/{iface}", ih.Get)
		r.Get("/interfaces/{iface}/status", ih.Status)

		r.Get("/interfaces/{iface}/peers", ph.List)
		r.Post("/interfaces/{iface}/peers", ph.Add)
		r.Get("/interfaces/{iface}/peers/{peer}", ph.Get)
		r.Patch("/interfaces/{iface}/peers/{peer}", ph.Patch)
		r.Delete("/interfaces/{iface}/peers/{peer}", ph.Delete)
		r.Post("/interfaces/{iface}/peers/{peer}/enable", ph.Enable)
		r.Post("/interfaces/{iface}/peers/{peer}/disable", ph.Disable)
		r.Post("/interfaces/{iface}/peers/{peer}/rotate-keys", ph.RotateKeys)
		r.Get("/interfaces/{iface}/peers/{peer}/config", ph.GetConfig)

		r.Post("/interfaces/{iface}/peers/{peer}/send/email", sh.SendEmail)
		r.Post("/interfaces/{iface}/peers/{peer}/send/threema", sh.SendThreema)
		r.Post("/interfaces/{iface}/peers/{peer}/tokens", th.Create)
		r.Get("/interfaces/{iface}/peers/{peer}/tokens", th.List)
		r.Delete("/tokens/{token}", th.Revoke)

		r.Get("/backup", backupHandler(s.peers, s.secrets, s.tokens))
	})

	// Embedded web UI — served without auth (JS prompts for API key, only /api/v1/* requires auth)
	r.Handle("/*", webUIHandler())

	return r
}

func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		slog.Info("http",
			"method", r.Method,
			"path", r.URL.Path,
			"status", ww.Status(),
			"duration_ms", time.Since(start).Milliseconds(),
			"ip", r.RemoteAddr,
		)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'")
		next.ServeHTTP(w, r)
	})
}
