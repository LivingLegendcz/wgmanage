package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/LivingLegendcz/wgmanage/internal/audit"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// Actors recorded in the audit log.
const (
	actorAPIKey = "api-key"
	actorClaim  = "claim-link"
)

// auditSpec describes what to record for one route. Only the listed JSON
// fields are copied from the request/response — never whole bodies, which
// can contain private keys, configs or claim tokens.
type auditSpec struct {
	action     string
	actor      string
	reqFields  []string
	respFields []string
}

// captureWriter records the status code and, when asked to, buffers the
// first bytes of the response body so selected fields can be audited.
type captureWriter struct {
	http.ResponseWriter
	status  int
	capture bool
	body    bytes.Buffer
}

const maxCapture = 64 << 10

func (c *captureWriter) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *captureWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	if c.capture && c.body.Len() < maxCapture {
		rest := maxCapture - c.body.Len()
		if len(b) < rest {
			rest = len(b)
		}
		c.body.Write(b[:rest])
	}
	return c.ResponseWriter.Write(b)
}

func (c *captureWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func pickFields(raw []byte, fields []string, into map[string]any) {
	if len(fields) == 0 || len(raw) == 0 {
		return
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	for _, f := range fields {
		if v, ok := m[f]; ok {
			var x any
			if json.Unmarshal(v, &x) == nil {
				into[f] = x
			}
		}
	}
}

func outcomeFor(status int) string {
	switch {
	case status >= 500:
		return audit.Failed
	case status >= 400:
		return audit.Denied
	default:
		return audit.OK
	}
}

// audited wraps a route so that every call is written to the audit log
// together with its outcome. It lives at the router level so that handlers
// stay free of audit plumbing and no route can be forgotten.
func (s *Server) audited(spec auditSpec) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.o.Audit == nil {
				next.ServeHTTP(w, r)
				return
			}
			details := map[string]any{}
			if len(spec.reqFields) > 0 && r.Body != nil {
				b, err := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(b))
				if err == nil {
					pickFields(b, spec.reqFields, details)
				}
			}

			ev := audit.Event{
				Actor:     spec.actor,
				IP:        clientIP(r),
				RequestID: middleware.GetReqID(r.Context()),
				Action:    spec.action,
				Iface:     chi.URLParam(r, "iface"),
				PeerID:    chi.URLParam(r, "peer"),
			}
			if ev.Actor == "" {
				ev.Actor = actorAPIKey
			}
			if id := chi.URLParam(r, "id"); id != "" {
				details["token_id"] = id
			}
			if id := chi.URLParam(r, "service"); id != "" {
				details["service_id"] = id
			}
			// Claim routes: resolve the token to its peer before the handler
			// burns it. The token itself is never logged.
			if tok := chi.URLParam(r, "token"); tok != "" && s.o.Tokens != nil {
				if t, ok, err := s.o.Tokens.Get(tok); err == nil && ok {
					ev.PeerID = t.PeerID
					details["token_id"] = t.ID
				}
			}
			// Name before the change (also covers delete).
			s.fillPeer(&ev)

			cw := &captureWriter{ResponseWriter: w, capture: len(spec.respFields) > 0}
			next.ServeHTTP(cw, r)
			if cw.status == 0 {
				cw.status = http.StatusOK
			}

			ev.Outcome = outcomeFor(cw.status)
			details["status"] = cw.status
			if ev.Outcome == audit.OK {
				pickFields(cw.body.Bytes(), spec.respFields, details)
				if ev.PeerID == "" {
					if id, ok := details["id"].(string); ok && spec.action == "peer.create" {
						ev.PeerID = id
						delete(details, "id")
					}
				}
				if ev.PeerName == "" {
					s.fillPeer(&ev)
				}
			}
			ev.Details = details
			// A claim request whose token is unknown says nothing about a
			// peer and can be sent by anyone: cap those entries.
			if spec.actor == actorClaim && ev.Outcome != audit.OK && ev.PeerID == "" && !s.allowAnonAudit(ev.IP) {
				securityLogs.log(ev.IP, slog.LevelWarn, "audit: "+spec.action+" not recorded (limit reached)", "ip", ev.IP, "status", cw.status)
				return
			}
			_ = s.o.Audit.Record(ev)
		})
	}
}

// fillPeer sets the peer name (and interface, for claim routes) from peers.yaml.
func (s *Server) fillPeer(ev *audit.Event) {
	if ev.PeerID == "" || s.o.Peers == nil {
		return
	}
	pf, err := s.o.Peers.Load()
	if err != nil {
		return
	}
	for name, iface := range pf.Interfaces {
		if p := wg.FindPeer(iface, ev.PeerID); p != nil {
			ev.PeerName = p.Name
			if ev.Iface == "" {
				ev.Iface = name
			}
			return
		}
	}
}

// Limits for audit entries that unauthenticated clients can cause: failed
// admin logins (auth.failed) and claim requests with an unknown token. Each
// adds a fsynced line to the audit log, so the size of a line and the number
// of such lines per minute are capped; anything above the cap is only logged
// to the journal.
const (
	authFailedMaxPath     = 256
	anonAuditPerClientMin = 10
	anonAuditGlobalMin    = 120
)

// allowAnonAudit reports whether an audit entry caused by an
// unauthenticated client may still be written. The per-client limit is
// checked first, so a client over its own limit does not use up the shared
// one.
func (s *Server) allowAnonAudit(ip string) bool {
	now := time.Now()
	return s.anonAuditClient.allow(rateKey(ip), now) && s.anonAuditGlobal.allow("*", now)
}

// truncatePath shortens p to at most max bytes without splitting a UTF-8
// sequence, marking a cut with "…".
func truncatePath(p string, max int) string {
	if len(p) <= max {
		return p
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(p[cut]) {
		cut--
	}
	return p[:cut] + "…"
}

// auditAuthFailures records rejected admin API logins. It must wrap
// BearerAuth so that it sees the 401.
func (s *Server) auditAuthFailures(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.o.Audit == nil {
			next.ServeHTTP(w, r)
			return
		}
		cw := &captureWriter{ResponseWriter: w}
		next.ServeHTTP(cw, r)
		if cw.status != http.StatusUnauthorized {
			return
		}
		ip := clientIP(r)
		if !s.allowAnonAudit(ip) {
			securityLogs.log(ip, slog.LevelWarn, "audit: auth.failed not recorded (limit reached)", "ip", ip, "method", truncatePath(r.Method, 32),
				"path", truncatePath(r.URL.Path, authFailedMaxPath))
			return
		}
		_ = s.o.Audit.Record(audit.Event{
			Actor:     "anonymous",
			IP:        ip,
			RequestID: middleware.GetReqID(r.Context()),
			Action:    "auth.failed",
			Outcome:   audit.Denied,
			Details:   map[string]any{"method": truncatePath(r.Method, 32), "path": truncatePath(r.URL.Path, authFailedMaxPath)},
		})
	})
}

// auditList serves GET /api/v1/audit?limit=N: newest entries first plus the
// result of verifying the whole chain.
func auditList(l *audit.Log) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := 200
		if v := r.URL.Query().Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 10000 {
				jsonError(w, errBadLimit, http.StatusBadRequest)
				return
			}
			limit = n
		}
		entries, err := l.Tail(limit)
		if err != nil {
			jsonError(w, err, http.StatusInternalServerError)
			return
		}
		jsonOK(w, map[string]any{
			"entries": entries,
			"verify":  l.Verify(),
		})
	}
}

type apiErr string

func (e apiErr) Error() string { return string(e) }

const errBadLimit = apiErr("limit must be between 1 and 10000")
