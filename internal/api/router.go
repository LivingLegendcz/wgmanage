package api

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// maxBodyBytes limits JSON request bodies (DoS protection).
const maxBodyBytes = 64 << 10

// Options holds everything the HTTP server needs.
type Options struct {
	Peers   *store.PeerStore
	Secrets *store.SecretStore
	Tokens  *store.TokenStore
	Mgr     wg.ManagerIface
	Recon   *wg.Reconciler

	APIKey       string
	AdminCIDRs   []string
	MasterSecret string
	// PublicBaseURL is the scheme://host[:port] under which claim links are
	// reachable from the internet. Empty = derived from the request.
	PublicBaseURL string
	TokenTTL      time.Duration

	SMTP    config.SMTPConfig
	Threema config.ThreemaConfig
}

type Server struct {
	o Options
}

func NewServer(o Options) *Server {
	if o.TokenTTL <= 0 {
		o.TokenTTL = 24 * time.Hour
	}
	return &Server{o: o}
}

func (s *Server) baseRouter() *chi.Mux {
	r := chi.NewRouter()
	// NOTE: middleware.RealIP is intentionally NOT used — it trusts
	// X-Forwarded-For from any client, which bypassed the admin IP allowlist
	// and the rate limiter.
	r.Use(middleware.RequestID)
	r.Use(requestLogger)
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)
	r.Use(MaxBody(maxBodyBytes))

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	return r
}

func (s *Server) mountClaim(r chi.Router) {
	th := s.tokensHandler()
	r.With(GlobalRateLimit(600), RateLimit(20)).Route("/claim", func(r chi.Router) {
		r.Get("/{token}", th.ClaimPage)
		r.Post("/{token}", th.ClaimConfirm)
		r.Get("/{token}/download", th.ClaimDownload)
	})
}

func (s *Server) tokensHandler() *TokensHandler {
	return NewTokensHandler(s.o.Peers, s.o.Secrets, s.o.Tokens, s.o.Mgr, s.o.MasterSecret, s.o.PublicBaseURL, s.o.TokenTTL)
}

// PublicHandler serves only the public claim pages. Use it on a listener
// reachable from the internet while the admin UI stays on the VPN address.
func (s *Server) PublicHandler() http.Handler {
	r := s.baseRouter()
	s.mountClaim(r)
	return r
}

// Handler serves the admin API, the web UI and the claim pages.
func (s *Server) Handler() http.Handler {
	r := s.baseRouter()
	s.mountClaim(r)

	adminMiddleware := []func(http.Handler) http.Handler{
		IPAllowlist(s.o.AdminCIDRs),
		RateLimit(200),
		BearerAuth(s.o.APIKey),
	}

	th := s.tokensHandler()
	ih := NewInterfacesHandler(s.o.Peers, s.o.Secrets, s.o.Recon)
	ph := NewPeersHandler(s.o.Peers, s.o.Secrets, s.o.Tokens, s.o.Mgr, s.o.Recon)
	sh := NewSendHandler(s.o.Peers, s.o.Secrets, s.o.Tokens, s.o.Mgr, s.o.SMTP, s.o.Threema, s.o.PublicBaseURL, s.o.MasterSecret, s.o.TokenTTL)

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
		r.Delete("/tokens/{id}", th.Revoke)

		r.Get("/backup", backupHandler(s.o.Peers))
	})

	// Embedded web UI — served without auth (JS prompts for API key, only /api/v1/* requires auth)
	r.Handle("/*", webUIHandler())

	return r
}

// logPath hides claim tokens: a full /claim/<token> path in the journal is a
// working one-time link.
func logPath(p string) string {
	if rest, ok := strings.CutPrefix(p, "/claim/"); ok {
		if _, suffix, found := strings.Cut(rest, "/"); found {
			return "/claim/***/" + suffix
		}
		return "/claim/***"
	}
	return p
}

func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		slog.Info("http",
			"method", r.Method,
			"path", logPath(r.URL.Path),
			"status", ww.Status(),
			"duration_ms", time.Since(start).Milliseconds(),
			"ip", clientIP(r),
		)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}
