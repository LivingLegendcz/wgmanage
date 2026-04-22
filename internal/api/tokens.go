package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/notify"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

type TokensHandler struct {
	peers        *store.PeerStore
	secrets      *store.SecretStore
	tokens       *store.TokenStore
	mgr          wg.ManagerIface
	masterSecret string
	domain       string
}

func NewTokensHandler(peers *store.PeerStore, secrets *store.SecretStore, tokens *store.TokenStore, mgr wg.ManagerIface, masterSecret, domain string) *TokensHandler {
	return &TokensHandler{
		peers:        peers,
		secrets:      secrets,
		tokens:       tokens,
		mgr:          mgr,
		masterSecret: masterSecret,
		domain:       domain,
	}
}

type createTokenRequest struct {
	Delivery string `json:"delivery"` // link, email, threema, qr
	TTLHours int    `json:"ttl_hours"`
}

func (h *TokensHandler) Create(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	var req createTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, err, 400)
		return
	}
	if req.TTLHours == 0 {
		req.TTLHours = 24
	}

	// Verify peer exists
	pf, err := h.peers.Load()
	if err != nil {
		jsonError(w, err, 500)
		return
	}
	if _, ok := pf.Interfaces[ifaceName]; !ok {
		jsonError(w, fmt.Errorf("interface not found"), 404)
		return
	}
	var found bool
	for _, p := range pf.Interfaces[ifaceName].Peers {
		if p.ID == peerID {
			found = true
			break
		}
	}
	if !found {
		jsonError(w, fmt.Errorf("peer not found"), 404)
		return
	}

	tokenStr, err := h.generateToken(peerID)
	if err != nil {
		jsonError(w, err, 500)
		return
	}

	t := model.Token{
		ID:        tokenStr[:8],
		PeerID:    peerID,
		Token:     tokenStr,
		ExpiresAt: time.Now().Add(time.Duration(req.TTLHours) * time.Hour),
		Used:      false,
	}
	if err := h.tokens.Add(t); err != nil {
		jsonError(w, err, 500)
		return
	}

	claimURL := buildClaimURL(r, h.domain, tokenStr)
	jsonOK(w, map[string]string{
		"token":     tokenStr,
		"claim_url": claimURL,
		"expires_at": t.ExpiresAt.Format(time.RFC3339),
	})
}

func (h *TokensHandler) List(w http.ResponseWriter, r *http.Request) {
	peerID := chi.URLParam(r, "peer")
	toks, err := h.tokens.ForPeer(peerID)
	if err != nil {
		jsonError(w, err, 500)
		return
	}
	jsonOK(w, toks)
}

func (h *TokensHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	tokenStr := chi.URLParam(r, "token")
	if err := h.tokens.Revoke(tokenStr); err != nil {
		jsonError(w, err, 404)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ClaimPage renders the public claim page (QR + download button).
func (h *TokensHandler) ClaimPage(w http.ResponseWriter, r *http.Request) {
	tokenStr := chi.URLParam(r, "token")
	t, ok, err := h.tokens.Get(tokenStr)
	if err != nil || !ok || t.Used || time.Now().After(t.ExpiresAt) {
		http.Error(w, "link expired or already used", http.StatusGone)
		return
	}
	if !h.verifyTokenHMAC(tokenStr, t.PeerID) {
		slog.Warn("claim page: HMAC verification failed", "token_id", t.ID, "ip", r.RemoteAddr)
		http.Error(w, "invalid token", http.StatusForbidden)
		return
	}

	pf, err := h.peers.Load()
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	peer, iface := h.findPeer(pf, t.PeerID)
	if peer == nil {
		http.Error(w, "peer not found", 404)
		return
	}

	tmpl := template.Must(template.New("claim").Parse(claimPageHTML))
	tmpl.Execute(w, map[string]any{
		"PeerName":  peer.Name,
		"Token":     tokenStr,
		"ExpiresAt": t.ExpiresAt.Format("2 Jan 2006 15:04 MST"),
		"Endpoint":  iface.Endpoint,
	})
}

// ClaimDownload serves the .conf file and marks the token as used atomically.
func (h *TokensHandler) ClaimDownload(w http.ResponseWriter, r *http.Request) {
	tokenStr := chi.URLParam(r, "token")

	// Claim atomically first — if this succeeds, the token is burned.
	t, ok, err := h.tokens.Claim(tokenStr)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	if !ok {
		http.Error(w, "link expired or already used", http.StatusGone)
		return
	}
	// Verify HMAC after claim — defends against injected tokens in tokens.yaml.
	if !h.verifyTokenHMAC(tokenStr, t.PeerID) {
		slog.Error("claim download: HMAC verification failed (possible tokens.yaml tampering)", "token_id", t.ID, "ip", r.RemoteAddr)
		http.Error(w, "invalid token", http.StatusForbidden)
		return
	}

	pf, err := h.peers.Load()
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	peer, iface := h.findPeer(pf, t.PeerID)
	if peer == nil {
		http.Error(w, "peer not found", 404)
		return
	}
	sec, err := h.secrets.Get(peer.ID)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	serverPubKey, err := h.mgr.DevicePublicKey(iface.Name)
	if err != nil {
		if iface.ServerPublicKey != "" {
			serverPubKey = iface.ServerPublicKey
		} else {
			http.Error(w, "server public key unavailable", 503)
			return
		}
	}
	conf, err := wg.RenderClientConf(iface, peer, sec, serverPubKey)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}

	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="wg0-%s.conf"`, peer.Name))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(conf))
}

// ClaimQR returns a QR code PNG for the claim page (inline in browser).
func (h *TokensHandler) ClaimQR(w http.ResponseWriter, r *http.Request) {
	tokenStr := chi.URLParam(r, "token")
	t, ok, err := h.tokens.Get(tokenStr)
	if err != nil || !ok || t.Used || time.Now().After(t.ExpiresAt) {
		http.Error(w, "link expired or already used", http.StatusGone)
		return
	}
	if !h.verifyTokenHMAC(tokenStr, t.PeerID) {
		slog.Warn("claim qr: HMAC verification failed", "token_id", t.ID, "ip", r.RemoteAddr)
		http.Error(w, "invalid token", http.StatusForbidden)
		return
	}

	pf, err := h.peers.Load()
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	peer, iface := h.findPeer(pf, t.PeerID)
	if peer == nil {
		http.Error(w, "peer not found", 404)
		return
	}
	sec, err := h.secrets.Get(peer.ID)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	serverPubKey, err := h.mgr.DevicePublicKey(iface.Name)
	if err != nil {
		if iface.ServerPublicKey != "" {
			serverPubKey = iface.ServerPublicKey
		} else {
			http.Error(w, "server public key unavailable", 503)
			return
		}
	}
	conf, err := wg.RenderClientConf(iface, peer, sec, serverPubKey)
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}

	png, err := notify.RenderQRPNG(conf)
	if err != nil {
		http.Error(w, "qr error", 500)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Write(png)
}

func (h *TokensHandler) generateToken(peerID string) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, []byte(h.masterSecret))
	mac.Write(nonce)
	mac.Write([]byte(peerID))
	sig := mac.Sum(nil)
	payload := append(nonce, sig...)
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

// verifyTokenHMAC verifies the HMAC signature of a token given the peer ID.
// Prevents forged tokens from being accepted even if tokens.yaml is compromised.
func (h *TokensHandler) verifyTokenHMAC(tokenStr, peerID string) bool {
	data, err := base64.RawURLEncoding.DecodeString(tokenStr)
	if err != nil || len(data) < 48 { // 16 nonce + 32 sha256
		return false
	}
	nonce, sig := data[:16], data[16:]
	mac := hmac.New(sha256.New, []byte(h.masterSecret))
	mac.Write(nonce)
	mac.Write([]byte(peerID))
	expected := mac.Sum(nil)
	return subtle.ConstantTimeCompare(sig, expected) == 1
}

// buildClaimURL constructs the claim URL.
// If publicHost is a domain → https://domain/claim/token
// If publicHost is a plain IP → http://ip:port/claim/token (port from listen address)
// Fallback → uses r.Host (whatever the client connected to)
func buildClaimURL(r *http.Request, publicHost, token string) string {
	if publicHost == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		host := r.Host
		if host == "" {
			host = "localhost"
		}
		return fmt.Sprintf("%s://%s/claim/%s", scheme, host, token)
	}
	ip := net.ParseIP(publicHost)
	if ip == nil {
		// hostname → HTTPS
		return fmt.Sprintf("https://%s/claim/%s", publicHost, token)
	}
	// raw IP → HTTP + port
	host := publicHost
	if ip.To4() == nil {
		// IPv6 needs brackets
		host = "[" + publicHost + "]"
	}
	if !strings.Contains(host, ":") {
		if _, port, err := net.SplitHostPort(r.Host); err == nil && port != "" {
			host = host + ":" + port
		}
	}
	return fmt.Sprintf("http://%s/claim/%s", host, token)
}

func (h *TokensHandler) findPeer(pf *store.PeersFile, peerID string) (*model.Peer, *model.Interface) {
	for _, iface := range pf.Interfaces {
		for i := range iface.Peers {
			if iface.Peers[i].ID == peerID {
				return &iface.Peers[i], iface
			}
		}
	}
	return nil, nil
}

const claimPageHTML = `<!DOCTYPE html>
<html lang="cs">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WireGuard – {{ .PeerName }}</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 480px; margin: 60px auto; padding: 0 20px; text-align: center; background: #f8f9fa; }
h1 { color: #212529; }
.card { background: white; border-radius: 12px; padding: 32px; box-shadow: 0 2px 8px rgba(0,0,0,.1); }
.qr { margin: 24px 0; }
.qr img { width: 240px; height: 240px; border: 1px solid #dee2e6; border-radius: 8px; }
.btn { display: inline-block; padding: 12px 28px; background: #0d6efd; color: white; border-radius: 8px; text-decoration: none; font-size: 1rem; margin-top: 16px; }
.btn:hover { background: #0b5ed7; }
.expires { color: #6c757d; font-size: .875rem; margin-top: 16px; }
</style>
</head>
<body>
<div class="card">
<h1>VPN přístup</h1>
<p>Konfigurace pro: <strong>{{ .PeerName }}</strong></p>
<div class="qr">
  <img src="/claim/{{ .Token }}/qr.png" alt="WireGuard QR kód">
  <p>Naskenuj v aplikaci WireGuard</p>
</div>
<a class="btn" href="/claim/{{ .Token }}/download">⬇ Stáhnout konfiguraci</a>
<p class="expires">Platnost do: {{ .ExpiresAt }}<br>Odkaz je jednorázový.</p>
</div>
</body>
</html>`
