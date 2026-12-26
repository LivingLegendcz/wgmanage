package api

import (
	"fmt"
	"net/http"
	"net/mail"
	"regexp"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/LivingLegendcz/wgmanage/internal/notify"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/go-chi/chi/v5"
)

var threemaIDRe = regexp.MustCompile(`^[0-9A-Z*][0-9A-Z]{7}$`)

type SendHandler struct {
	peers         *store.PeerStore
	secrets       *store.SecretStore
	tokens        *store.TokenStore
	mgr           wg.ManagerIface
	smtp          config.SMTPConfig
	threema       config.ThreemaConfig
	publicBaseURL string
	master        string
	ttl           time.Duration
}

func NewSendHandler(peers *store.PeerStore, secrets *store.SecretStore, tokens *store.TokenStore, mgr wg.ManagerIface, smtp config.SMTPConfig, threema config.ThreemaConfig, publicBaseURL, master string, ttl time.Duration) *SendHandler {
	return &SendHandler{peers: peers, secrets: secrets, tokens: tokens, mgr: mgr, smtp: smtp, threema: threema, publicBaseURL: publicBaseURL, master: master, ttl: ttl}
}

type sendEmailRequest struct {
	To string `json:"to"`
}

type sendThreemaRequest struct {
	ThreemaID string `json:"threema_id"`
}

// SendEmail issues a claim link and e-mails it. The config and QR code (which
// contain the private key) are attached only when smtp.attach_config = true.
func (h *SendHandler) SendEmail(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	if h.smtp.Host == "" {
		jsonError(w, fmt.Errorf("SMTP is not configured in config.toml ([smtp] section)"), http.StatusServiceUnavailable)
		return
	}

	var req sendEmailRequest
	if err := decodeJSON(r, &req); err != nil || req.To == "" {
		jsonError(w, fmt.Errorf("field 'to' (e-mail address) is required"), http.StatusBadRequest)
		return
	}
	addr, err := mail.ParseAddress(req.To)
	if err != nil {
		jsonError(w, fmt.Errorf("invalid e-mail address: %w", err), http.StatusBadRequest)
		return
	}

	msg, status, err := h.buildMsg(r, ifaceName, peerID, h.smtp.AttachConfig)
	if err != nil {
		jsonError(w, err, status)
		return
	}
	msg.Recipient = addr.Address

	en := notify.NewEmailNotifier(h.smtp.Host, h.smtp.Port, h.smtp.User, h.smtp.Password, h.smtp.From)
	en.STARTTLS = h.smtp.STARTTLS
	if err := en.Send(r.Context(), msg); err != nil {
		jsonError(w, fmt.Errorf("sending the e-mail failed: %w", err), http.StatusBadGateway)
		return
	}

	jsonOK(w, map[string]string{"status": "sent", "to": addr.Address, "claim_url": msg.ClaimURL})
}

// SendThreema sends a claim URL via Threema Gateway to the given Threema ID.
func (h *SendHandler) SendThreema(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	if h.threema.GatewayID == "" || h.threema.APISecret == "" {
		//lint:ignore ST1005 Threema is a proper noun
		jsonError(w, fmt.Errorf("Threema is not configured in config.toml ([threema] gateway_id and api_secret)"), http.StatusServiceUnavailable)
		return
	}

	var req sendThreemaRequest
	if err := decodeJSON(r, &req); err != nil || !threemaIDRe.MatchString(req.ThreemaID) {
		jsonError(w, fmt.Errorf("field 'threema_id' is required (8-character Threema ID, capital letters and digits)"), http.StatusBadRequest)
		return
	}

	msg, status, err := h.buildMsg(r, ifaceName, peerID, false)
	if err != nil {
		jsonError(w, err, status)
		return
	}
	msg.Recipient = req.ThreemaID

	tn := notify.NewThreemaNotifier(h.threema.GatewayID, h.threema.APISecret)
	if h.threema.PrivateKey != "" {
		key, err := notify.ParseThreemaPrivateKey(h.threema.PrivateKey)
		if err != nil {
			jsonError(w, err, http.StatusInternalServerError)
			return
		}
		tn.WithE2E(key)
	}
	if err := tn.Send(r.Context(), msg); err != nil {
		jsonError(w, fmt.Errorf("sending via Threema failed: %w", err), http.StatusBadGateway)
		return
	}

	jsonOK(w, map[string]any{"status": "sent", "threema_id": req.ThreemaID, "claim_url": msg.ClaimURL, "end_to_end": tn.E2E()})
}

// buildMsg checks that a config can be issued for the peer, creates a claim
// link and optionally renders the config + QR for attachment. Any failure
// (including token creation) aborts sending — a message without a working
// link is never sent.
func (h *SendHandler) buildMsg(r *http.Request, ifaceName, peerID string, attach bool) (notify.Message, int, error) {
	iface, status, err := loadPeer(h.peers, ifaceName, peerID)
	if err != nil {
		return notify.Message{}, status, err
	}
	if !wg.FindPeer(iface, peerID).Active(time.Now()) {
		return notify.Message{}, http.StatusConflict, errPeerInactive
	}
	conf, peer, err := wg.ClientConfig(iface, peerID, h.secrets, h.mgr)
	if err != nil {
		return notify.Message{}, configErrorStatus(err), fmt.Errorf("konfiguraci nelze vydat: %w", err)
	}

	tok, t, err := h.tokens.Issue(peerID, h.master, h.ttl)
	if err != nil {
		return notify.Message{}, http.StatusInternalServerError, fmt.Errorf("creating the link: %w", err)
	}
	msg := notify.Message{
		PeerName:  peer.Name,
		ClaimURL:  ClaimURL(r, h.publicBaseURL, tok),
		ExpiresAt: t.ExpiresAt,
		FileName:  wg.ConfFileName(ifaceName, peer.Name),
	}
	if attach {
		png, err := notify.RenderQRPNG(conf)
		if err != nil {
			return notify.Message{}, http.StatusInternalServerError, fmt.Errorf("generating the QR code: %w", err)
		}
		msg.Config = conf
		msg.QRCodePNG = png
	}
	return msg, 0, nil
}
