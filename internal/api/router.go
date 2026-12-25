package api

import (
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/audit"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/token"
	"github.com/LivingLegendcz/wgmanage/internal/web"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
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
	// Activity (optional) and IdleAfter mark idle peers in the peer list.
	Activity  *store.ActivityStore
	IdleAfter time.Duration
	// Audit receives every change made through the API. Nil disables auditing.
	Audit *audit.Log

	APIKey     string
	AdminCIDRs []string
	// TrustedProxies are reverse proxies whose X-Forwarded-For is believed
	// (server.trusted_proxies). Empty = the TCP peer is always the client.
	TrustedProxies []netip.Prefix
	MasterSecret   string
	// PublicBaseURL is the scheme://host[:port] under which claim links are
	// reachable from the internet. Empty = derived from the request.
	PublicBaseURL string
	TokenTTL      time.Duration
	// PanelAddr is the listen address of the admin UI (server.listen_https),
	// for the firewall check.
	PanelAddr string

	SMTP    config.SMTPConfig
	Threema config.ThreemaConfig
}

type Server struct {
	o Options
	// Caps for audit entries that unauthenticated clients can cause
	// (failed admin logins, claim requests with an unknown token), so that
	// they cannot grow the audit log without bound. See allowAnonAudit.
	anonAuditClient *slidingWindow
	anonAuditGlobal *slidingWindow
}

func NewServer(o Options) *Server {
	if o.TokenTTL <= 0 {
		o.TokenTTL = 24 * time.Hour
	}
	return &Server{
		o:               o,
		anonAuditClient: newSlidingWindow(anonAuditPerClientMin, time.Minute),
		anonAuditGlobal: newSlidingWindow(anonAuditGlobalMin, time.Minute),
	}
}

func (s *Server) baseRouter() *chi.Mux {
	r := chi.NewRouter()
	// NOTE: middleware.RealIP is intentionally NOT used — it trusts
	// X-Forwarded-For from any client, which bypassed the admin IP allowlist
	// and the rate limiter. clientIPMiddleware believes it only from
	// configured proxies, and runs first so every later step sees the same
	// client IP.
	r.Use(clientIPMiddleware(s.o.TrustedProxies))
	r.Use(middleware.RequestID)
	r.Use(requestLogger)
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)
	r.Use(MaxBody(maxBodyBytes))

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	// Static assets of the claim pages (CSS, JS, QR library). Served on the
	// public listener too; they contain nothing secret.
	r.Handle("/assets/*", web.Assets())
	return r
}

func (s *Server) mountClaim(r chi.Router) {
	th := s.tokensHandler()
	ch := &ClientKeysHandler{TokensHandler: th, recon: s.o.Recon}
	claimAudit := func(action string) func(http.Handler) http.Handler {
		return s.audited(auditSpec{action: action, actor: actorClaim})
	}
	// claimGate first splits the requests by their token. A token stored
	// in tokens.yaml (claimable, used or expired) is limited per token only,
	// so a user with a real link gets in however many other clients there
	// are. Everything else (made-up tokens) is limited per client, 60/min
	// per IPv6 /48 (IPv4: per address) and then 20/min per IPv4 address or
	// IPv6 /64, and then shares one global budget. A flood of made-up links
	// can exhaust those limits or fill their tables, but never reaches the
	// users with real links.
	gate := s.claimGate()
	r.Route("/claim", func(r chi.Router) {
		r.With(gate).Get("/{token}", th.ClaimPage)
		r.With(gate, claimAudit("claim.server_keys")).Post("/{token}", th.ClaimConfirm)
		r.With(gate, claimAudit("claim.download")).Get("/{token}/download", th.ClaimDownload)
		r.With(gate, claimAudit("claim.client_keys")).Post("/{token}/pubkey", ch.ClaimPublicKey)
	})
}

// Limits of claimGate: requests per minute for one stored token, and for
// all requests with an unknown token together.
const (
	claimPerTokenMin     = 30
	claimFailedGlobalMin = 600
)

// claimGate limits a claim request by its token: a stored token per token
// (that table holds at most the tokens in tokens.yaml), any other per
// client and then globally. One gate serves all claim routes, so they share
// the limits.
func (s *Server) claimGate() func(http.Handler) http.Handler {
	perToken := newSlidingWindow(claimPerTokenMin, time.Minute)
	per48 := newSlidingWindow(60, time.Minute)
	per64 := newSlidingWindow(20, time.Minute)
	failed := newSlidingWindow(claimFailedGlobalMin, time.Minute)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := chi.URLParam(r, "token")
			now := time.Now()
			var ok bool
			if s.o.Tokens != nil && s.o.Tokens.Known(tok) {
				ok = perToken.allow(token.Hash(tok), now)
			} else {
				ip := clientIP(r)
				ok = per48.allow(rateKeyBits(ip, 48), now) && per64.allow(rateKey(ip), now) && failed.allow("*", now)
			}
			if !ok {
				claimFail(w, r, "too many requests", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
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
		s.auditAuthFailures,
		BearerAuth(s.o.APIKey),
	}

	th := s.tokensHandler()
	ih := NewInterfacesHandler(s.o.Peers, s.o.Secrets, s.o.Recon)
	ph := NewPeersHandler(s.o.Peers, s.o.Secrets, s.o.Tokens, s.o.Mgr, s.o.Recon)
	ph.activity, ph.idleAfter = s.o.Activity, s.o.IdleAfter
	sh := NewSendHandler(s.o.Peers, s.o.Secrets, s.o.Tokens, s.o.Mgr, s.o.SMTP, s.o.Threema, s.o.PublicBaseURL, s.o.MasterSecret, s.o.TokenTTL)

	nh := newNetworkHandler(s.o)

	a := func(action string, fields ...[]string) func(http.Handler) http.Handler {
		spec := auditSpec{action: action}
		if len(fields) > 0 {
			spec.reqFields = fields[0]
		}
		if len(fields) > 1 {
			spec.respFields = fields[1]
		}
		return s.audited(spec)
	}

	r.With(adminMiddleware...).Route("/api/v1", func(r chi.Router) {
		r.Get("/interfaces", ih.List)
		r.With(a("interface.create", []string{"name", "subnet", "listen_port", "endpoint", "dns", "route_mode", "routes"})).Post("/interfaces", ih.Add)
		r.Get("/interfaces/{iface}", ih.Get)
		r.With(a("interface.update", []string{"dns", "route_mode", "routes"})).Patch("/interfaces/{iface}", ih.Patch)
		r.Get("/route-modes", RouteModes)
		r.Get("/interfaces/{iface}/status", ih.Status)

		r.Get("/interfaces/{iface}/network", nh.Overview)
		r.Get("/interfaces/{iface}/firewall", nh.Firewall)
		serviceFields := []string{"name", "type", "peer_id", "address", "port", "ports"}
		r.With(a("service.create", serviceFields, []string{"id"})).Post("/interfaces/{iface}/services", nh.AddService)
		r.With(a("service.update", serviceFields)).Patch("/interfaces/{iface}/services/{service}", nh.PatchService)
		r.With(a("service.delete")).Delete("/interfaces/{iface}/services/{service}", nh.DeleteService)

		r.Get("/interfaces/{iface}/peers", ph.List)
		r.With(a("peer.create", []string{"name", "expires_at", "public_key", "route_mode", "routes", "dns", "device"}, []string{"id", "allowed_ips", "public_key"})).Post("/interfaces/{iface}/peers", ph.Add)
		r.Get("/interfaces/{iface}/peers/{peer}", ph.Get)
		r.With(a("peer.update", []string{"name", "enabled", "notes", "expires_at", "route_mode", "routes", "dns", "device"})).Patch("/interfaces/{iface}/peers/{peer}", ph.Patch)
		r.With(a("peer.delete")).Delete("/interfaces/{iface}/peers/{peer}", ph.Delete)
		r.With(a("peer.enable")).Post("/interfaces/{iface}/peers/{peer}/enable", ph.Enable)
		r.With(a("peer.disable")).Post("/interfaces/{iface}/peers/{peer}/disable", ph.Disable)
		r.With(a("peer.rotate_keys", nil, []string{"public_key"})).Post("/interfaces/{iface}/peers/{peer}/rotate-keys", ph.RotateKeys)
		r.With(a("peer.config_export")).Get("/interfaces/{iface}/peers/{peer}/config", ph.GetConfig)

		r.With(a("peer.send_email", []string{"to"})).Post("/interfaces/{iface}/peers/{peer}/send/email", sh.SendEmail)
		r.With(a("peer.send_threema", []string{"threema_id"})).Post("/interfaces/{iface}/peers/{peer}/send/threema", sh.SendThreema)
		r.With(a("token.create", []string{"ttl_hours"}, []string{"id", "expires_at"})).Post("/interfaces/{iface}/peers/{peer}/tokens", th.Create)
		r.Get("/interfaces/{iface}/peers/{peer}/tokens", th.List)
		r.With(a("token.revoke")).Delete("/tokens/{id}", th.Revoke)

		r.With(a("backup.export")).Get("/backup", backupHandler(s.o.Peers))
		r.Get("/audit", auditList(s.o.Audit))
	})

	// Embedded web UI — served without auth (JS prompts for API key, only /api/v1/* requires auth)
	r.Handle("/*", webUIHandler())

	return r
}

// logPath hides claim tokens: a full /claim/<token> path in the journal is a
// working one-time link.
// logPathMax bounds a logged request path: an unauthenticated client must
// not be able to make a log line long enough for journald to split it
// (LineMax, 48 KiB), because the continuation would start a new journal
// entry with text the client chose.
const logPathMax = 512

func logPath(p string) string {
	if rest, ok := strings.CutPrefix(p, "/claim/"); ok {
		if _, suffix, found := strings.Cut(rest, "/"); found {
			return truncatePath("/claim/***/"+suffix, logPathMax)
		}
		return "/claim/***"
	}
	return truncatePath(p, logPathMax)
}

func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		requestLogs.log(slog.LevelInfo, "http",
			"method", truncatePath(r.Method, 32),
			"path", logPath(r.URL.Path),
			"status", ww.Status(),
			"duration_ms", time.Since(start).Milliseconds(),
			"ip", clientIP(r),
		)
	})
}

// contentSecurityPolicy allows only same-origin scripts and styles: no
// inline <script>/<style>, no style="" or onclick="" attributes. data: and
// blob: images are needed for the QR codes rendered in the page.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; " +
	"connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
		next.ServeHTTP(w, r)
	})
}
