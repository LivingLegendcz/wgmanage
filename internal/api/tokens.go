package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/i18n"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/notify"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/token"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/go-chi/chi/v5"
)

type TokensHandler struct {
	peers         *store.PeerStore
	secrets       *store.SecretStore
	tokens        *store.TokenStore
	mgr           wg.ManagerIface
	masterSecret  string
	publicBaseURL string
	defaultTTL    time.Duration
}

func NewTokensHandler(peers *store.PeerStore, secrets *store.SecretStore, tokens *store.TokenStore, mgr wg.ManagerIface, masterSecret, publicBaseURL string, defaultTTL time.Duration) *TokensHandler {
	return &TokensHandler{
		peers:         peers,
		secrets:       secrets,
		tokens:        tokens,
		mgr:           mgr,
		masterSecret:  masterSecret,
		publicBaseURL: publicBaseURL,
		defaultTTL:    defaultTTL,
	}
}

var errPeerInactive = errors.New("peer is disabled or expired — no claim link can be issued")

type createTokenRequest struct {
	TTLHours int `json:"ttl_hours"`
}

func (h *TokensHandler) Create(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	var req createTokenRequest
	if err := decodeJSON(r, &req); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	ttl := h.defaultTTL
	if req.TTLHours != 0 {
		ttl = time.Duration(req.TTLHours) * time.Hour
		if req.TTLHours < 1 || ttl > store.MaxTokenTTL {
			jsonError(w, fmt.Errorf("ttl_hours must be between 1 and %d", int(store.MaxTokenTTL.Hours())), http.StatusBadRequest)
			return
		}
	}

	iface, status, err := loadPeer(h.peers, ifaceName, peerID)
	if err != nil {
		jsonError(w, err, status)
		return
	}
	if !wg.FindPeer(iface, peerID).Active(time.Now()) {
		jsonError(w, errPeerInactive, http.StatusConflict)
		return
	}

	tokenStr, t, err := h.tokens.Issue(peerID, h.masterSecret, ttl)
	if err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]string{
		"id":         t.ID,
		"token":      tokenStr,
		"claim_url":  ClaimURL(r, h.publicBaseURL, tokenStr),
		"expires_at": t.ExpiresAt.Format(time.RFC3339),
	})
}

// List returns token metadata (ID, expiry, used) — never the token itself.
func (h *TokensHandler) List(w http.ResponseWriter, r *http.Request) {
	peerID := chi.URLParam(r, "peer")
	toks, err := h.tokens.ForPeer(peerID)
	if err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	jsonOK(w, toks)
}

// Revoke invalidates a token by its ID (as returned by Create/List).
func (h *TokensHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	if err := h.tokens.Revoke(chi.URLParam(r, "id")); err != nil {
		jsonError(w, err, http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// validToken checks that tok exists, is unused, unexpired and correctly signed.
func (h *TokensHandler) validToken(w http.ResponseWriter, r *http.Request, tok string) (model.Token, bool) {
	t, ok, err := h.tokens.Get(tok)
	if err != nil {
		claimFail(w, r, "server error", http.StatusInternalServerError)
		return t, false
	}
	if !ok || t.Used || time.Now().After(t.ExpiresAt) {
		claimFail(w, r, "link expired or already used", http.StatusGone)
		return t, false
	}
	if !token.Verify(tok, t.PeerID, h.masterSecret) {
		slog.Warn("claim: HMAC verification failed (possible tokens.yaml tampering)", "token_id", t.ID, "ip", clientIP(r))
		claimFail(w, r, "invalid token", http.StatusForbidden)
		return t, false
	}
	// A disabled or expired peer gets no configuration, even with a link
	// issued before it was disabled.
	pf, err := h.peers.Load()
	if err != nil {
		claimFail(w, r, "server error", http.StatusInternalServerError)
		return t, false
	}
	if iface := findPeerIface(pf, t.PeerID); iface != nil {
		if p := wg.FindPeer(iface, t.PeerID); !p.Active(time.Now()) {
			claimFail(w, r, "link expired or already used", http.StatusGone)
			return t, false
		}
	}
	return t, true
}

// claimFail answers a failed claim request. A person opening the link in a
// browser (GET of the page itself) gets a readable HTML page; scripts
// (POST, /download) keep the plain-text error. The status code is the same.
func claimFail(w http.ResponseWriter, r *http.Request, msg string, status int) {
	if r.Method != http.MethodGet || strings.HasSuffix(r.URL.Path, "/download") {
		http.Error(w, msg, status)
		return
	}
	kind := "generic"
	switch status {
	case http.StatusGone:
		kind = "gone"
	case http.StatusTooManyRequests:
		kind = "toomany"
	case http.StatusForbidden, http.StatusNotFound:
		kind = "invalid"
	}
	l := claimLang(r)
	data := claimPageData(r, l)
	data["Title"] = i18n.T(l, "claim.err."+kind+".title")
	data["Text"] = i18n.T(l, "claim.err."+kind+".text")
	setNoStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := claimErrorTmpl.Execute(w, data); err != nil {
		slog.Error("claim error page render", "err", err)
	}
}

// renderForToken renders the client config for the token's peer.
func (h *TokensHandler) renderForToken(w http.ResponseWriter, t model.Token) (string, *model.Peer, *model.Interface, bool) {
	pf, err := h.peers.Load()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return "", nil, nil, false
	}
	iface := findPeerIface(pf, t.PeerID)
	if iface == nil {
		http.Error(w, "peer not found", http.StatusNotFound)
		return "", nil, nil, false
	}
	conf, peer, err := wg.ClientConfig(iface, t.PeerID, h.secrets, h.mgr)
	if err != nil {
		slog.Error("claim: render config", "token_id", t.ID, "peer", t.PeerID, "err", err)
		status := http.StatusInternalServerError
		if errors.Is(err, wg.ErrNoServerKey) {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, "configuration unavailable", status)
		return "", nil, nil, false
	}
	return conf, peer, iface, true
}

// burn marks the token used. Called only after the config has been rendered
// successfully, so a server-side failure does not destroy the link; if two
// requests race, only the one that wins the atomic Claim gets the config.
func (h *TokensHandler) burn(w http.ResponseWriter, tok string) bool {
	_, ok, err := h.tokens.Claim(tok)
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return false
	}
	if !ok {
		http.Error(w, "link expired or already used", http.StatusGone)
		return false
	}
	return true
}

// ClaimPage (GET) shows a confirmation page without any secret material.
// Link previews (mail clients, messengers) only issue GETs, so they can
// neither burn the link nor obtain the private key.
func (h *TokensHandler) ClaimPage(w http.ResponseWriter, r *http.Request) {
	tok := chi.URLParam(r, "token")
	t, ok := h.validToken(w, r, tok)
	if !ok {
		return
	}
	pf, err := h.peers.Load()
	if err != nil {
		claimFail(w, r, "server error", http.StatusInternalServerError)
		return
	}
	iface := findPeerIface(pf, t.PeerID)
	if iface == nil {
		claimFail(w, r, "peer not found", http.StatusNotFound)
		return
	}
	peer := wg.FindPeer(iface, t.PeerID)
	hasServerKey := false
	if sec, err := h.secrets.Get(t.PeerID); err == nil && sec.PrivateKey != "" {
		hasServerKey = true
	}
	l := claimLang(r)
	data := claimPageData(r, l)
	data["PeerName"] = peer.Name
	data["Token"] = tok
	data["ExpiresAt"] = i18n.FormatTimeZone(l, t.ExpiresAt)
	data["HasServerKey"] = hasServerKey
	setNoStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := claimPageTmpl.Execute(w, data); err != nil {
		slog.Error("claim page render", "err", err)
	}
}

// ClaimConfirm (POST) burns the token and returns the config exactly once:
// QR code and download are embedded in this single response.
func (h *TokensHandler) ClaimConfirm(w http.ResponseWriter, r *http.Request) {
	tok := chi.URLParam(r, "token")
	t, ok := h.validToken(w, r, tok)
	if !ok {
		return
	}
	conf, peer, iface, ok := h.renderForToken(w, t)
	if !ok {
		return
	}
	png, err := notify.RenderQRPNG(conf)
	if err != nil {
		http.Error(w, "qr error", http.StatusInternalServerError)
		return
	}
	if !h.burn(w, tok) {
		return
	}
	setNoStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := claimPageData(r, claimLang(r))
	data["PeerName"] = peer.Name
	data["QR"] = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
	data["Download"] = template.URL("data:text/plain;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(conf)))
	data["FileName"] = wg.ConfFileName(iface.Name, peer.Name)
	data["Config"] = conf
	if err := claimResultTmpl.Execute(w, data); err != nil {
		slog.Error("claim result render", "err", err)
	}
}

// ClaimDownload serves the .conf file directly (for curl/scripts) and burns
// the token.
func (h *TokensHandler) ClaimDownload(w http.ResponseWriter, r *http.Request) {
	tok := chi.URLParam(r, "token")
	t, ok := h.validToken(w, r, tok)
	if !ok {
		return
	}
	conf, peer, iface, ok := h.renderForToken(w, t)
	if !ok {
		return
	}
	if !h.burn(w, tok) {
		return
	}
	setNoStore(w)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, wg.ConfFileName(iface.Name, peer.Name)))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(conf))
}

func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}

// ClaimURL builds the public claim link. publicBaseURL (scheme://host[:port])
// is preferred; without it the URL is derived from the request.
func ClaimURL(r *http.Request, publicBaseURL, tok string) string {
	if publicBaseURL != "" {
		return publicBaseURL + "/claim/" + url.PathEscape(tok)
	}
	scheme := "http"
	if r != nil && r.TLS != nil {
		scheme = "https"
	}
	host := "localhost"
	if r != nil && r.Host != "" {
		host = r.Host
	}
	return fmt.Sprintf("%s://%s/claim/%s", scheme, host, url.PathEscape(tok))
}

// PublicBaseURL computes scheme://host[:port] for claim links from the public
// host and the address the claim pages are served on.
func PublicBaseURL(publicHost, listenAddr string, tls bool) string {
	if publicHost == "" {
		return ""
	}
	scheme, defPort := "https", "443"
	if !tls {
		scheme, defPort = "http", "80"
	}
	host := publicHost
	if ip := net.ParseIP(publicHost); ip != nil && ip.To4() == nil {
		host = "[" + publicHost + "]"
	}
	if _, port, err := net.SplitHostPort(listenAddr); err == nil && port != "" && port != defPort {
		host += ":" + port
	}
	return scheme + "://" + host
}

func findPeerIface(pf *store.PeersFile, peerID string) *model.Interface {
	for _, iface := range pf.Interfaces {
		if wg.FindPeer(iface, peerID) != nil {
			return iface
		}
	}
	return nil
}

func decodeJSON(r *http.Request, v any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

// claimLang picks the language of a claim page: ?lang= in the URL (set by
// the language switcher on the page), otherwise server.language.
func claimLang(r *http.Request) i18n.Lang {
	if l, ok := i18n.Parse(r.URL.Query().Get("lang")); ok {
		return l
	}
	return i18n.Default()
}

type claimLangLink struct {
	Code    string
	Name    string
	Current bool
}

// claimPageData is the template data every claim page shares: the language,
// the translation helpers and the language switcher.
func claimPageData(r *http.Request, l i18n.Lang) map[string]any {
	links := make([]claimLangLink, 0, len(i18n.Supported))
	for _, s := range i18n.Supported {
		links = append(links, claimLangLink{Code: string(s), Name: i18n.Names[s], Current: s == l})
	}
	return map[string]any{
		"Lang":  string(l),
		"Langs": links,
		"T":     func(key string, args ...any) string { return i18n.T(l, key, args...) },
		// Only for catalog keys ending in ".html": trusted, fixed markup.
		"H": func(key string) template.HTML {
			if !strings.HasSuffix(key, ".html") {
				return template.HTML(template.HTMLEscapeString(i18n.T(l, key)))
			}
			return template.HTML(i18n.T(l, key))
		},
	}
}

// Claim pages carry no inline CSS or JS (the CSP forbids it); styles and the
// browser-side key generation live in /assets/.
const claimHead = `<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<link rel="stylesheet" href="/assets/claim.css">`

const claimBrand = `<div class="brand"><span class="mark" aria-hidden="true"></span>{{ call .T "claim.brand" }}</div>`

// claimLangNav switches the language by reloading the page with ?lang=.
// Not on the result page: that one answers a POST and cannot be reloaded.
const claimLangNav = `<nav class="langs" aria-label="{{ call .T "claim.language" }}">
{{- range .Langs }}<a href="?lang={{ .Code }}" lang="{{ .Code }}" hreflang="{{ .Code }}"{{ if .Current }} aria-current="true"{{ end }}>{{ .Name }}</a>{{ end -}}
</nav>`

// claimHowTo explains both import paths; claim.js marks the one that fits
// the visitor's device (data-platform) as primary.
const claimHowTo = `<ul class="howto">
  <li data-for="mobile">{{ call .H "claim.howto.mobile.html" }}</li>
  <li data-for="desktop">{{ call .H "claim.howto.desktop.html" }}</li>
</ul>`

var claimPageTmpl = template.Must(template.New("claim").Parse(`<!DOCTYPE html>
<html lang="{{ .Lang }}">
<head>
` + claimHead + `
<title>{{ call .T "claim.brand" }} – {{ .PeerName }}</title>
<script src="/assets/qrcode.js" defer></script>
<script src="/assets/claim.js" defer></script>
</head>
<body>
<main class="page">
<div class="page-head">` + claimBrand + claimLangNav + `</div>
<h1>{{ .PeerName }}</h1>
<p class="sub">{{ call .T "claim.sub" .ExpiresAt }}</p>

<div id="claim-start">
<ol class="steps">
  <li><b>{{ call .T "claim.step1.title" }}</b> {{ call .T "claim.step1.text" }}
    <a href="https://www.wireguard.com/install/" target="_blank" rel="noopener noreferrer">{{ call .T "claim.step1.link" }}</a>{{ call .T "claim.step1.end" }}</li>
  <li><b>{{ call .T "claim.step2.title" }}</b> {{ call .H "claim.step2.text.html" }}</li>
</ol>

<div id="claim-js" class="hidden">
  <button class="btn" type="button" id="client-claim-btn" data-endpoint="/claim/{{ .Token }}/pubkey?lang={{ .Lang }}"
    data-t-generating="{{ call .T "claim.js.generating" }}"
    data-t-keygen-failed="{{ call .T "claim.js.keygen_failed" }}"
    data-t-sending="{{ call .T "claim.js.sending" }}"
    data-t-network="{{ call .T "claim.js.network" }}"
    data-t-error="{{ call .T "claim.js.error" }}"
    data-t-retry="{{ call .T "claim.js.retry" }}"
    data-t-cannot-continue="{{ call .T "claim.js.cannot_continue" }}"
    data-t-unsupported="{{ call .T "claim.js.unsupported" }}">{{ call .T "claim.create" }}</button>
  <p class="note">{{ call .T "claim.keys_note" }}</p>
</div>
<div id="claim-error" class="error hidden" role="alert"></div>

{{ if .HasServerKey }}
<details id="legacy-claim" class="secondary">
<summary>{{ call .T "claim.legacy.summary" }}</summary>
<form method="post" action="/claim/{{ .Token }}?lang={{ .Lang }}">
  <p>{{ call .T "claim.legacy.text" }}</p>
  <button class="btn btn-secondary" type="submit">{{ call .T "claim.legacy.button" }}</button>
</form>
</details>
{{ else }}
<noscript><p class="error">{{ call .T "claim.noscript" }}</p></noscript>
{{ end }}
</div>

<div id="claim-result" class="hidden">
  <p class="done">{{ call .T "claim.ready" }}</p>
  <div class="result">
    <figure class="qr">
      <img id="qr-img" alt="{{ call .T "claim.qr_alt" }}">
    </figure>
    <div class="result-side">
      ` + claimHowTo + `
      <a class="btn" id="download-link" href="#">{{ call .T "claim.download" }}</a>
    </div>
  </div>
  <details class="secondary"><summary>{{ call .T "claim.show_config" }}</summary><pre id="config-text"></pre></details>
  <p class="warn">{{ call .T "claim.warn_client" }}</p>
</div>
</main>
</body>
</html>`))

var claimResultTmpl = template.Must(template.New("claimResult").Parse(`<!DOCTYPE html>
<html lang="{{ .Lang }}">
<head>
` + claimHead + `
<title>{{ call .T "claim.brand" }} – {{ .PeerName }}</title>
<script src="/assets/claim.js" defer></script>
</head>
<body>
<main class="page">
` + claimBrand + `
<h1>{{ .PeerName }}</h1>
<p class="done">{{ call .T "claim.ready" }}</p>
<div class="result">
  <figure class="qr">
    <img src="{{ .QR }}" alt="{{ call .T "claim.qr_alt" }}">
  </figure>
  <div class="result-side">
    ` + claimHowTo + `
    <a class="btn" href="{{ .Download }}" download="{{ .FileName }}">{{ call .T "claim.download" }}</a>
  </div>
</div>
<details class="secondary"><summary>{{ call .T "claim.show_config" }}</summary><pre>{{ .Config }}</pre></details>
<p class="warn">{{ call .T "claim.warn_server" }}</p>
</main>
</body>
</html>`))

// claimErrorTmpl is shown to people who open a claim link in a browser that
// no longer works, instead of a bare text/plain error.
var claimErrorTmpl = template.Must(template.New("claimError").Parse(`<!DOCTYPE html>
<html lang="{{ .Lang }}">
<head>
` + claimHead + `
<title>{{ call .T "claim.brand" }} – {{ .Title }}</title>
</head>
<body>
<main class="page">
<div class="page-head">` + claimBrand + claimLangNav + `</div>
<h1>{{ .Title }}</h1>
<p class="lead">{{ .Text }}</p>
<p class="muted">{{ call .T "claim.ask_admin" }}</p>
</main>
</body>
</html>`))
