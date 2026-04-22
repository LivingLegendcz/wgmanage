package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/notify"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

type SendHandler struct {
	peers   *store.PeerStore
	secrets *store.SecretStore
	tokens  *store.TokenStore
	mgr     wg.ManagerIface
	smtp    config.SMTPConfig
	threema config.ThreemaConfig
	domain  string
	master  string
}

func NewSendHandler(peers *store.PeerStore, secrets *store.SecretStore, tokens *store.TokenStore, mgr wg.ManagerIface, smtp config.SMTPConfig, threema config.ThreemaConfig, domain, master string) *SendHandler {
	return &SendHandler{peers: peers, secrets: secrets, tokens: tokens, mgr: mgr, smtp: smtp, threema: threema, domain: domain, master: master}
}

type sendEmailRequest struct {
	To string `json:"to"`
}

type sendThreemaRequest struct {
	ThreemaID string `json:"threema_id"`
}

// SendEmail generates a claim token and sends email with QR code + config attachment.
func (h *SendHandler) SendEmail(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	if h.smtp.Host == "" {
		jsonError(w, fmt.Errorf("SMTP není nakonfigurováno v config.toml ([smtp] sekce)"), 503)
		return
	}

	var req sendEmailRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.To == "" {
		jsonError(w, fmt.Errorf("pole 'to' (emailová adresa) je povinné"), 400)
		return
	}

	conf, qrPNG, peerName, claimURL, err := h.buildMsg(r, ifaceName, peerID)
	if err != nil {
		jsonError(w, err, 422)
		return
	}

	en := notify.NewEmailNotifier(h.smtp.Host, h.smtp.Port, h.smtp.User, h.smtp.Password, h.smtp.From, h.smtp.STARTTLS)
	if err := en.Send(r.Context(), notify.Message{
		PeerName:  peerName,
		Config:    conf,
		QRCodePNG: qrPNG,
		ClaimURL:  claimURL,
		Recipient: req.To,
	}); err != nil {
		jsonError(w, fmt.Errorf("odeslání emailu selhalo: %w", err), 502)
		return
	}

	jsonOK(w, map[string]string{"status": "sent", "to": req.To, "claim_url": claimURL})
}

// SendThreema sends a claim URL via Threema Gateway to the given Threema ID.
func (h *SendHandler) SendThreema(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	if h.threema.GatewayID == "" || h.threema.APISecret == "" {
		jsonError(w, fmt.Errorf("Threema není nakonfigurováno v config.toml ([threema] gateway_id a api_secret)"), 503)
		return
	}

	var req sendThreemaRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ThreemaID == "" {
		jsonError(w, fmt.Errorf("pole 'threema_id' je povinné (8znakový Threema identifikátor)"), 400)
		return
	}

	_, _, peerName, claimURL, err := h.buildMsg(r, ifaceName, peerID)
	if err != nil {
		jsonError(w, err, 422)
		return
	}

	tn := notify.NewThreemaNotifier(h.threema.GatewayID, h.threema.APISecret)
	if err := tn.Send(r.Context(), notify.Message{
		PeerName:  peerName,
		ClaimURL:  claimURL,
		Recipient: req.ThreemaID,
	}); err != nil {
		jsonError(w, fmt.Errorf("odeslání Threemou selhalo: %w", err), 502)
		return
	}

	jsonOK(w, map[string]string{"status": "sent", "threema_id": req.ThreemaID, "claim_url": claimURL})
}

// buildMsg loads peer config, renders .conf + QR and generates a claim link.
func (h *SendHandler) buildMsg(r *http.Request, ifaceName, peerID string) (conf string, qrPNG []byte, peerName, claimURL string, err error) {
	pf, e := h.peers.Load()
	if e != nil {
		return "", nil, "", "", fmt.Errorf("načtení peer dat: %w", e)
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		return "", nil, "", "", fmt.Errorf("interface %s nenalezen", ifaceName)
	}
	var peer *model.Peer
	for i := range iface.Peers {
		if iface.Peers[i].ID == peerID {
			peer = &iface.Peers[i]
			break
		}
	}
	if peer == nil {
		return "", nil, "", "", fmt.Errorf("peer nenalezen")
	}

	sec, e := h.secrets.Get(peerID)
	if e != nil {
		return "", nil, "", "", fmt.Errorf("privátní klíč není dostupný — nelze odeslat konfiguraci")
	}

	serverPubKey, e := h.mgr.DevicePublicKey(ifaceName)
	if e != nil {
		if iface.ServerPublicKey != "" {
			serverPubKey = iface.ServerPublicKey
		} else {
			return "", nil, "", "", fmt.Errorf("server public key nedostupný")
		}
	}

	conf, e = wg.RenderClientConf(iface, peer, sec, serverPubKey)
	if e != nil {
		return "", nil, "", "", fmt.Errorf("generování konfigurace: %w", e)
	}
	qrPNG, e = notify.RenderQRPNG(conf)
	if e != nil {
		return "", nil, "", "", fmt.Errorf("generování QR: %w", e)
	}

	th := &TokensHandler{peers: h.peers, secrets: h.secrets, tokens: h.tokens, mgr: h.mgr, masterSecret: h.master, domain: h.domain}
	if tokenStr, te := th.generateToken(peerID); te == nil {
		tok := model.Token{ID: tokenStr[:8], PeerID: peerID, Token: tokenStr, ExpiresAt: time.Now().Add(24 * time.Hour)}
		if h.tokens.Add(tok) == nil {
			claimURL = buildClaimURL(r, h.domain, tokenStr)
		}
	}

	return conf, qrPNG, peer.Name, claimURL, nil
}
