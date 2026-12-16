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

	"github.com/go-chi/chi/v5"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/notify"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/token"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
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
	title, text := "Něco se pokazilo", "Na serveru došlo k chybě. Zkuste to prosím za chvíli znovu."
	switch status {
	case http.StatusGone:
		title, text = "Odkaz už neplatí", "Tento odkaz už byl použit, vypršela mu platnost, nebo správce přístup vypnul. Každý odkaz funguje jen jednou."
	case http.StatusTooManyRequests:
		title, text = "Příliš mnoho požadavků", "Server teď dostává příliš mnoho požadavků. Zkuste odkaz otevřít znovu za minutu."
	case http.StatusForbidden, http.StatusNotFound:
		title, text = "Neplatný odkaz", "Tento odkaz není platný. Zkontrolujte, že jste ho zkopírovali celý."
	}
	setNoStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := claimErrorTmpl.Execute(w, map[string]string{"Title": title, "Text": text}); err != nil {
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
	setNoStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := claimPageTmpl.Execute(w, map[string]any{
		"PeerName":     peer.Name,
		"Token":        tok,
		"ExpiresAt":    t.ExpiresAt.Format("2 Jan 2006 15:04 MST"),
		"HasServerKey": hasServerKey,
	}); err != nil {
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
	if err := claimResultTmpl.Execute(w, map[string]any{
		"PeerName": peer.Name,
		"QR":       template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)),
		"Download": template.URL("data:text/plain;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(conf))),
		"FileName": wg.ConfFileName(iface.Name, peer.Name),
		"Config":   conf,
	}); err != nil {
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

// Claim pages carry no inline CSS or JS (the CSP forbids it); styles and the
// browser-side key generation live in /assets/.
const claimHead = `<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<link rel="stylesheet" href="/assets/claim.css">`

const claimBrand = `<div class="brand"><span class="mark" aria-hidden="true"></span>VPN přístup</div>`

// claimHowTo explains both import paths; claim.js marks the one that fits
// the visitor's device (data-platform) as primary.
const claimHowTo = `<ul class="howto">
  <li data-for="mobile"><b>Telefon nebo tablet:</b> v aplikaci WireGuard klepněte na <b>+</b> a zvolte <b>Naskenovat QR kód</b>.</li>
  <li data-for="desktop"><b>Počítač:</b> stáhněte soubor a v aplikaci WireGuard zvolte <b>Importovat tunel ze souboru</b>.</li>
</ul>`

var claimPageTmpl = template.Must(template.New("claim").Parse(`<!DOCTYPE html>
<html lang="cs">
<head>
` + claimHead + `
<title>VPN přístup – {{ .PeerName }}</title>
<script src="/assets/qrcode.js" defer></script>
<script src="/assets/claim.js" defer></script>
</head>
<body>
<main class="page">
` + claimBrand + `
<h1>{{ .PeerName }}</h1>
<p class="sub">Jednorázový odkaz · platí do {{ .ExpiresAt }}</p>

<div id="claim-start">
<ol class="steps">
  <li><b>Nainstalujte aplikaci WireGuard.</b> Oficiální klient je zdarma pro
    <a href="https://www.wireguard.com/install/" target="_blank" rel="noopener noreferrer">Windows, macOS, Linux, Android i iOS</a>.</li>
  <li><b>Vytvořte konfiguraci.</b> Odkaz funguje <strong>jen jednou</strong>: QR kód a soubor se zobrazí jen teď, mějte aplikaci připravenou.</li>
</ol>

<div id="claim-js" class="hidden">
  <button class="btn" type="button" id="client-claim-btn" data-endpoint="/claim/{{ .Token }}/pubkey">Vytvořit konfiguraci</button>
  <p class="note">Klíče vzniknou přímo v tomto prohlížeči. Soukromý klíč neopustí vaše zařízení a server ho nezná.</p>
</div>
<div id="claim-error" class="error hidden" role="alert"></div>

{{ if .HasServerKey }}
<details id="legacy-claim" class="secondary">
<summary>Nefunguje to? Použít konfiguraci vytvořenou serverem</summary>
<form method="post" action="/claim/{{ .Token }}">
  <p>Záložní cesta pro starší prohlížeče. Klíče v tomto případě vytvořil server.</p>
  <button class="btn btn-secondary" type="submit">Zobrazit konfiguraci ze serveru</button>
</form>
</details>
{{ else }}
<noscript><p class="error">Pro vytvoření konfigurace je potřeba zapnout JavaScript.</p></noscript>
{{ end }}
</div>

<div id="claim-result" class="hidden">
  <p class="done">Konfigurace je připravená.</p>
  <div class="result">
    <figure class="qr">
      <img id="qr-img" alt="QR kód s konfigurací WireGuard">
    </figure>
    <div class="result-side">
      ` + claimHowTo + `
      <a class="btn" id="download-link" href="#">Stáhnout soubor .conf</a>
    </div>
  </div>
  <details class="secondary"><summary>Zobrazit text konfigurace</summary><pre id="config-text"></pre></details>
  <p class="warn">Odkaz je teď použitý a znovu nefunguje. Soukromý klíč existuje jen na této stránce: po importu ji zavřete a nikomu ji nepřeposílejte.</p>
</div>
</main>
</body>
</html>`))

var claimResultTmpl = template.Must(template.New("claimResult").Parse(`<!DOCTYPE html>
<html lang="cs">
<head>
` + claimHead + `
<title>VPN přístup – {{ .PeerName }}</title>
<script src="/assets/claim.js" defer></script>
</head>
<body>
<main class="page">
` + claimBrand + `
<h1>{{ .PeerName }}</h1>
<p class="done">Konfigurace je připravená.</p>
<div class="result">
  <figure class="qr">
    <img src="{{ .QR }}" alt="QR kód s konfigurací WireGuard">
  </figure>
  <div class="result-side">
    ` + claimHowTo + `
    <a class="btn" href="{{ .Download }}" download="{{ .FileName }}">Stáhnout soubor .conf</a>
  </div>
</div>
<details class="secondary"><summary>Zobrazit text konfigurace</summary><pre>{{ .Config }}</pre></details>
<p class="warn">Odkaz je teď použitý a znovu nefunguje. Tuto stránku po importu zavřete a nikomu ji nepřeposílejte.</p>
</main>
</body>
</html>`))

// claimErrorTmpl is shown to people who open a claim link in a browser that
// no longer works, instead of a bare text/plain error.
var claimErrorTmpl = template.Must(template.New("claimError").Parse(`<!DOCTYPE html>
<html lang="cs">
<head>
` + claimHead + `
<title>VPN přístup – {{ .Title }}</title>
</head>
<body>
<main class="page">
` + claimBrand + `
<h1>{{ .Title }}</h1>
<p class="lead">{{ .Text }}</p>
<p class="muted">Požádejte správce VPN o nový odkaz.</p>
</main>
</body>
</html>`))
