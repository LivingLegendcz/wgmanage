package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/i18n"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/go-chi/chi/v5"
)

// ClientPrivateKeyPlaceholder stands in for the private key in the config
// returned to the claim page; the browser substitutes its own key locally.
const ClientPrivateKeyPlaceholder = "__CLIENT_PRIVATE_KEY__"

// ClientKeysHandler implements the "zero-knowledge" claim: the browser
// generates the key pair, sends only the public key, and the server replaces
// the peer's key with it. The server never sees the private key; it stores
// only a fresh preshared key.
type ClientKeysHandler struct {
	*TokensHandler
	recon *wg.Reconciler
}

type claimPubKeyRequest struct {
	PublicKey string `json:"public_key"`
}

type claimPubKeyResponse struct {
	PeerName string `json:"peer_name"`
	FileName string `json:"file_name"`
	// Config is the full client config with ClientPrivateKeyPlaceholder in
	// place of the private key.
	Config string `json:"config"`
}

func claimJSONError(w http.ResponseWriter, msg string, code int) {
	setNoStore(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// statusRecorder lets us reuse validToken (which writes plain-text errors)
// while answering the claim page's fetch() with JSON.
type statusRecorder struct {
	header http.Header
	status int
}

func (s *statusRecorder) Header() http.Header         { return s.header }
func (s *statusRecorder) Write(b []byte) (int, error) { return len(b), nil }
func (s *statusRecorder) WriteHeader(code int)        { s.status = code }

func claimStatusMessage(l i18n.Lang, code int) string {
	switch code {
	case http.StatusGone:
		return i18n.T(l, "claim.api.gone")
	case http.StatusForbidden:
		return i18n.T(l, "claim.api.forbidden")
	case http.StatusNotFound:
		return i18n.T(l, "claim.api.not_found")
	default:
		return i18n.T(l, "claim.api.failed")
	}
}

// ClaimPublicKey (POST /claim/{token}/pubkey) burns the token, installs the
// client's public key with a new preshared key and returns the config
// template.
func (h *ClientKeysHandler) ClaimPublicKey(w http.ResponseWriter, r *http.Request) {
	tok := chi.URLParam(r, "token")
	l := claimLang(r)
	rec := &statusRecorder{header: http.Header{}}
	t, ok := h.validToken(rec, r, tok)
	if !ok {
		claimJSONError(w, claimStatusMessage(l, rec.status), rec.status)
		return
	}

	var req claimPubKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		claimJSONError(w, i18n.T(l, "claim.api.bad_request"), http.StatusBadRequest)
		return
	}
	pub, err := wg.ParsePublicKey(req.PublicKey)
	if err != nil {
		claimJSONError(w, i18n.T(l, "claim.api.bad_key"), http.StatusBadRequest)
		return
	}

	pf, err := h.peers.Load()
	if err != nil {
		claimJSONError(w, claimStatusMessage(l, 500), http.StatusInternalServerError)
		return
	}
	iface := findPeerIface(pf, t.PeerID)
	if iface == nil {
		claimJSONError(w, claimStatusMessage(l, 404), http.StatusNotFound)
		return
	}
	if h.recon != nil {
		switch err := h.recon.CheckClientKey(iface.Name, pub); {
		case errors.Is(err, wg.ErrKernelStateUnknown):
			claimJSONError(w, claimStatusMessage(l, 503), http.StatusServiceUnavailable)
			return
		case err != nil:
			claimJSONError(w, i18n.T(l, "claim.api.key_in_use"), http.StatusConflict)
			return
		}
	}
	if pf.PublicKeyInUse(pub, t.PeerID) {
		claimJSONError(w, i18n.T(l, "claim.api.key_in_use"), http.StatusConflict)
		return
	}
	// Everything that can fail for server-side reasons is checked before the
	// token is burned, so the user can retry with the same link.
	serverPub, err := h.mgr.DevicePublicKey(iface.Name)
	if err != nil || serverPub == "" {
		serverPub = iface.ServerPublicKey
	}
	if serverPub == "" {
		claimJSONError(w, claimStatusMessage(l, 503), http.StatusServiceUnavailable)
		return
	}
	psk, err := wg.GeneratePresharedKey()
	if err != nil {
		claimJSONError(w, claimStatusMessage(l, 500), http.StatusInternalServerError)
		return
	}
	// A key rotation must not interleave with the key change below: burning
	// the link, storing the secret and replacing the key happen as one step
	// (see keyChangeMu), and the key is only replaced if it is still the
	// one this claim was validated against.
	var expectedKey string
	if p := wg.FindPeer(iface, t.PeerID); p != nil {
		expectedKey = p.PublicKey
	}
	keyChangeMu.Lock()
	defer keyChangeMu.Unlock()
	if _, ok, err := h.tokens.Claim(tok); err != nil || !ok {
		code := http.StatusGone
		if err != nil {
			code = http.StatusInternalServerError
		}
		claimJSONError(w, claimStatusMessage(l, code), code)
		return
	}

	newSecret := &model.Secret{PresharedKey: psk}
	oldSecret, oldSecErr := h.secrets.Get(t.PeerID)
	if err := h.secrets.Set(t.PeerID, newSecret); err != nil {
		slog.Error("claim pubkey: store secret", "peer", t.PeerID, "err", err)
		claimJSONError(w, claimStatusMessage(l, 500), http.StatusInternalServerError)
		return
	}
	before, after, err := h.peers.ReplacePeerKey(iface.Name, t.PeerID, expectedKey, pub, model.KeyOriginClient)
	if err != nil {
		if oldSecErr == nil {
			_ = h.secrets.Set(t.PeerID, oldSecret)
		}
		code := http.StatusInternalServerError
		if errors.Is(err, store.ErrDuplicatePublicKey) || errors.Is(err, store.ErrPeerKeyChanged) {
			code = http.StatusConflict
		}
		slog.Error("claim pubkey: update peer", "peer", t.PeerID, "err", err)
		claimJSONError(w, claimStatusMessage(l, code), code)
		return
	}

	// Swap the key in the kernel; the reconciler fixes anything that fails here.
	// Only a managed key is removed: a peer that declared the key of a
	// hand-configured peer must not remove that peer.
	if before.PublicKey != "" && before.PublicKey != pub && (h.recon == nil || h.recon.IsManaged(iface.Name, before.PublicKey)) {
		if err := h.mgr.RemovePeer(iface.Name, before.PublicKey); err != nil && !errors.Is(err, wg.ErrUnavailable) {
			slog.Warn("claim pubkey: remove old key from kernel", "peer", t.PeerID, "err", err)
		}
	}
	// Record the key as managed (SyncConf) before it reaches the kernel: a
	// key found in the kernel that is not managed is a hand-configured peer.
	if h.recon != nil {
		if err := h.recon.SyncConf(iface.Name); err != nil {
			slog.Warn("claim pubkey: sync server conf", "iface", iface.Name, "err", err)
		}
	}
	if after.Active(time.Now()) && (h.recon == nil || h.recon.IsManaged(iface.Name, pub)) {
		if err := h.mgr.AddPeer(iface.Name, wg.PeerConfig{PublicKey: pub, PresharedKey: psk, AllowedIP: after.AllowedIPs}); err != nil {
			slog.Warn("claim pubkey: add to kernel (will sync on reconcile)", "peer", t.PeerID, "err", err)
		}
	}

	conf, err := wg.RenderClientConf(iface, &after, &model.Secret{PrivateKey: ClientPrivateKeyPlaceholder, PresharedKey: psk}, serverPub)
	if err != nil {
		slog.Error("claim pubkey: render config", "peer", t.PeerID, "err", err)
		claimJSONError(w, claimStatusMessage(l, 500), http.StatusInternalServerError)
		return
	}
	setNoStore(w)
	jsonOK(w, claimPubKeyResponse{
		PeerName: after.Name,
		FileName: wg.ConfFileName(iface.Name, after.Name),
		Config:   conf,
	})
}
