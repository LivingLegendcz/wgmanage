package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/i18n"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// OnlineThreshold is how recent the last handshake must be for "online".
const OnlineThreshold = wg.OnlineThreshold

type PeersHandler struct {
	peers   *store.PeerStore
	secrets *store.SecretStore
	tokens  *store.TokenStore
	mgr     wg.ManagerIface
	recon   *wg.Reconciler
	// activity / idleAfter: optional idle detection for the peer list.
	activity  *store.ActivityStore
	idleAfter time.Duration
}

func NewPeersHandler(peers *store.PeerStore, secrets *store.SecretStore, tokens *store.TokenStore, mgr wg.ManagerIface, recon *wg.Reconciler) *PeersHandler {
	return &PeersHandler{peers: peers, secrets: secrets, tokens: tokens, mgr: mgr, recon: recon}
}

// errPeerExpired is returned when an expired peer is (re-)enabled without a
// new expiry.
var errCustomNoRoutes = errors.New("route_mode custom needs at least one network in routes")

var errPeerExpired = errors.New("peer has expired — set a new expires_at (or null) to enable it again")

// revokeTokens invalidates all claim links of a peer: after a key rotation,
// disable or delete an old link must not hand out a configuration.
func (h *PeersHandler) revokeTokens(peerID, op string) {
	if h.tokens == nil {
		return
	}
	if n, err := h.tokens.RevokeForPeer(peerID); err != nil {
		slog.Error("revoke claim links after "+op, "peer", peerID, "err", err)
	} else if n > 0 {
		slog.Info("revoked claim links", "peer", peerID, "count", n, "reason", op)
	}
}

// loadPeer returns the interface and verifies that the peer exists, together
// with the HTTP status to use on failure.
func loadPeer(peers *store.PeerStore, ifaceName, peerID string) (*model.Interface, int, error) {
	pf, err := peers.Load()
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("interface %s not found", ifaceName)
	}
	if peerID != "" && wg.FindPeer(iface, peerID) == nil {
		return nil, http.StatusNotFound, wg.ErrPeerNotFound
	}
	return iface, 0, nil
}

func (h *PeersHandler) reconcile(op string) {
	if err := h.recon.Reconcile(); err != nil {
		slog.Warn("reconcile after "+op, "err", err)
	}
}

// managed reports whether pub may be removed from the kernel directly: only
// keys wgmanage manages, never a hand-configured peer whose key a declared
// peer shares.
func (h *PeersHandler) managed(ifaceName, pub string) bool {
	return h.recon == nil || h.recon.IsManaged(ifaceName, pub)
}

// keyChangeMu serializes the two operations that replace a peer's key from
// different sides: the admin's key rotation and a claim with the client's
// own key. Without it a claim that burned its link just before the rotation
// revoked the links would overwrite the rotated key afterwards.
var keyChangeMu sync.Mutex

func (h *PeersHandler) syncConf(ifaceName, op string) {
	if err := h.recon.SyncConf(ifaceName); err != nil {
		slog.Warn("sync server conf after "+op, "iface", ifaceName, "err", err)
	}
}

func (h *PeersHandler) List(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	iface, status, err := loadPeer(h.peers, ifaceName, "")
	if err != nil {
		jsonError(w, err, status)
		return
	}

	// Enrich with live stats
	stats, _ := h.mgr.Stats(ifaceName)
	statsMap := make(map[string]wg.PeerStats)
	for _, s := range stats {
		statsMap[s.PublicKey] = s
	}

	type peerResp struct {
		model.Peer
		Online        bool       `json:"online"`
		LastHandshake *time.Time `json:"last_handshake,omitempty"`
		RxBytes       int64      `json:"rx_bytes"`
		TxBytes       int64      `json:"tx_bytes"`
		HasPrivateKey bool       `json:"has_private_key"` // false = imported without key, can't issue config
		// RemoteEndpoint is the address the client last connected from, as
		// seen by the kernel (ip:port). Empty until the first handshake.
		RemoteEndpoint string `json:"remote_endpoint,omitempty"`
		// LastSeen is the last handshake remembered across restarts
		// (activity.yaml); Idle = active but not seen for idle_days.
		LastSeen *time.Time `json:"last_seen,omitempty"`
		Idle     bool       `json:"idle"`
		// IPConflict: the peer is not configured in WireGuard because its
		// AllowedIPs overlap another peer.
		IPConflict string `json:"ip_conflict,omitempty"`
	}
	var act store.ActivityFile
	if h.activity != nil {
		if a, err := h.activity.Snapshot(); err == nil {
			act = a
		} else {
			slog.Warn("list peers: activity unavailable", "err", err)
		}
	}
	conflicts := iface.IPConflicts(time.Now())
	if h.recon != nil {
		conflicts = h.recon.IPConflicts(ifaceName, iface)
	}
	now := time.Now()
	out := make([]peerResp, len(iface.Peers))
	for i, p := range iface.Peers {
		pr := peerResp{Peer: p}
		if t, ok := act.LastSeen[p.ID]; ok {
			pr.LastSeen = &t
		}
		pr.Idle = wg.Idle(p, act, h.idleAfter, now)
		if c, ok := conflicts[p.ID]; ok {
			pr.IPConflict = c.Error()
		}
		if s, ok := statsMap[p.PublicKey]; ok && !s.LastHandshake.IsZero() {
			pr.LastHandshake = &s.LastHandshake
			pr.RxBytes = s.RxBytes
			pr.TxBytes = s.TxBytes
			pr.Online = time.Since(s.LastHandshake) < OnlineThreshold
			pr.RemoteEndpoint = s.Endpoint
			if pr.LastSeen == nil || s.LastHandshake.After(*pr.LastSeen) {
				pr.LastSeen = pr.LastHandshake
			}
			if pr.Idle && h.idleAfter > 0 && now.Sub(s.LastHandshake) < h.idleAfter {
				pr.Idle = false
			}
		}
		sec, err := h.secrets.Get(p.ID)
		switch {
		case err == nil:
			pr.HasPrivateKey = sec.PrivateKey != ""
		case !errors.Is(err, store.ErrSecretNotFound):
			slog.Error("list peers: secrets unavailable", "peer", p.ID, "err", err)
		}
		out[i] = pr
	}
	jsonOK(w, out)
}

type addPeerRequest struct {
	Name      string     `json:"name"`
	Notes     string     `json:"notes"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// PublicKey ("bring your own key"): the client generated its key pair
	// itself; the server stores only a preshared key.
	PublicKey string `json:"public_key,omitempty"`
	// RouteMode / Routes: which traffic the client sends into the tunnel
	// ("" = interface default), see model.RouteMode.
	RouteMode string `json:"route_mode,omitempty"`
	Routes    string `json:"routes,omitempty"`
	// DNS for the client config; missing = the interface's, "" = none.
	DNS *string `json:"dns,omitempty"`
	// Device is what the peer is (model.DeviceTypes).
	Device string `json:"device,omitempty"`
}

// checkRoutes validates a route mode and routes pair and returns the
// normalized routes. custom needs at least one network.
func checkRoutes(mode, routes string) (string, error) {
	if err := model.ValidateRouteMode(mode); err != nil {
		return "", err
	}
	norm, err := model.NormalizeRoutes(routes)
	if err != nil {
		return "", fmt.Errorf("routes: %w", err)
	}
	if model.RouteMode(mode) == model.RouteCustom && norm == "" {
		return "", fmt.Errorf("route_mode custom needs at least one network in routes")
	}
	return norm, nil
}

func (h *PeersHandler) Add(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	var req addPeerRequest
	if err := decodeJSON(r, &req); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	if err := validate.PeerName(req.Name); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	if err := model.ValidateDeviceType(req.Device); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	if req.DNS != nil {
		if err := validate.DNS(*req.DNS); err != nil {
			jsonError(w, err, http.StatusBadRequest)
			return
		}
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()) {
		jsonError(w, fmt.Errorf("expires_at must be in the future"), http.StatusBadRequest)
		return
	}
	routes, err := checkRoutes(req.RouteMode, req.Routes)
	if err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	if _, status, err := loadPeer(h.peers, ifaceName, ""); err != nil {
		jsonError(w, err, status)
		return
	}

	kp, err := wg.GenerateKeyPair()
	if err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	keyOrigin := ""
	if req.PublicKey != "" {
		pub, err := wg.ParsePublicKey(req.PublicKey)
		if err != nil {
			jsonError(w, err, http.StatusBadRequest)
			return
		}
		if pf, err := h.peers.Load(); err == nil && pf.PublicKeyInUse(pub, "") {
			jsonError(w, store.ErrDuplicatePublicKey, http.StatusConflict)
			return
		}
		if h.recon != nil {
			if err := h.recon.CheckClientKey(ifaceName, pub); err != nil {
				code := http.StatusConflict
				if errors.Is(err, wg.ErrKernelStateUnknown) {
					code = http.StatusServiceUnavailable
				}
				jsonError(w, err, code)
				return
			}
		}
		kp.PublicKey, kp.PrivateKey, keyOrigin = pub, "", model.KeyOriginClient
	}

	peer := model.Peer{
		ID:        uuid.New().String(),
		Name:      req.Name,
		PublicKey: kp.PublicKey,
		Enabled:   true,
		ExpiresAt: req.ExpiresAt,
		CreatedAt: time.Now().UTC(),
		Notes:     req.Notes,
		KeyOrigin: keyOrigin,
		RouteMode: req.RouteMode,
		Routes:    routes,
		DNS:       req.DNS,
		Device:    req.Device,
	}

	if err := h.secrets.Set(peer.ID, &model.Secret{
		PrivateKey:   kp.PrivateKey,
		PresharedKey: kp.PresharedKey,
	}); err != nil {
		jsonError(w, fmt.Errorf("store secret: %w", err), http.StatusInternalServerError)
		return
	}

	// AddPeerAutoIP allocates the next free IP and saves atomically —
	// prevents IP collisions under concurrent requests.
	allocatedIP, err := h.peers.AddPeerAutoIP(ifaceName, peer)
	if err != nil {
		_ = h.secrets.Delete(peer.ID) // rollback secret
		jsonError(w, fmt.Errorf("store peer: %w", err), http.StatusInternalServerError)
		return
	}
	peer.AllowedIPs = allocatedIP

	// Record the key as managed (SyncConf) before it reaches the kernel: a
	// key found in the kernel that is not managed is a hand-configured peer.
	// Only a managed key goes to the kernel directly: when SyncConf could not
	// read the kernel, the reconcile that reads it adds the peer.
	h.syncConf(ifaceName, "add")
	if h.managed(ifaceName, peer.PublicKey) {
		if err := h.mgr.AddPeer(ifaceName, wg.PeerConfigFor(&peer, &model.Secret{PresharedKey: kp.PresharedKey})); err != nil {
			slog.Warn("wgctrl add peer (will sync on reconcile)", "peer", peer.Name, "err", err)
		}
	}

	jsonOK(w, peer)
}

func (h *PeersHandler) Get(w http.ResponseWriter, r *http.Request) {
	iface, status, err := loadPeer(h.peers, chi.URLParam(r, "iface"), chi.URLParam(r, "peer"))
	if err != nil {
		jsonError(w, err, status)
		return
	}
	jsonOK(w, wg.FindPeer(iface, chi.URLParam(r, "peer")))
}

type patchPeerRequest struct {
	Name    *string `json:"name,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
	Notes   *string `json:"notes,omitempty"`
	// ExpiresAt distinguishes "field missing" (nil RawMessage → keep) from
	// explicit `null` (→ clear expiry) and a timestamp (→ set).
	ExpiresAt json.RawMessage `json:"expires_at,omitempty"`
	// RouteMode "" = inherit from the interface.
	RouteMode *string `json:"route_mode,omitempty"`
	Routes    *string `json:"routes,omitempty"`
	// DNS: missing = keep, null = the interface's, "" = none.
	DNS    json.RawMessage `json:"dns,omitempty"`
	Device *string         `json:"device,omitempty"`
}

func (h *PeersHandler) Patch(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")
	var req patchPeerRequest
	if err := decodeJSON(r, &req); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	if req.Name != nil {
		if err := validate.PeerName(*req.Name); err != nil {
			jsonError(w, err, http.StatusBadRequest)
			return
		}
	}
	if req.Device != nil {
		if err := model.ValidateDeviceType(*req.Device); err != nil {
			jsonError(w, err, http.StatusBadRequest)
			return
		}
	}
	setExpiry := req.ExpiresAt != nil
	var expiresAt *time.Time
	if setExpiry && !bytes.Equal(bytes.TrimSpace(req.ExpiresAt), []byte("null")) {
		var t time.Time
		if err := json.Unmarshal(req.ExpiresAt, &t); err != nil {
			jsonError(w, fmt.Errorf("expires_at must be an RFC 3339 timestamp or null"), http.StatusBadRequest)
			return
		}
		expiresAt = &t
	}
	var dns *string
	if req.DNS != nil {
		if err := json.Unmarshal(req.DNS, &dns); err != nil {
			jsonError(w, fmt.Errorf("dns must be a string or null"), http.StatusBadRequest)
			return
		}
		if dns != nil {
			if err := validate.DNS(*dns); err != nil {
				jsonError(w, err, http.StatusBadRequest)
				return
			}
		}
	}
	if req.RouteMode != nil {
		if err := model.ValidateRouteMode(*req.RouteMode); err != nil {
			jsonError(w, err, http.StatusBadRequest)
			return
		}
	}
	if req.Routes != nil {
		norm, err := model.NormalizeRoutes(*req.Routes)
		if err != nil {
			jsonError(w, fmt.Errorf("routes: %w", err), http.StatusBadRequest)
			return
		}
		req.Routes = &norm
	}
	iface, status, err := loadPeer(h.peers, ifaceName, peerID)
	if err != nil {
		jsonError(w, err, status)
		return
	}

	var updated, before model.Peer
	err = h.peers.UpdatePeer(ifaceName, peerID, func(p *model.Peer) error {
		before = *p
		if req.Name != nil {
			p.Name = *req.Name
		}
		if req.Enabled != nil {
			p.Enabled = *req.Enabled
		}
		if req.Notes != nil {
			p.Notes = *req.Notes
		}
		if req.Device != nil {
			p.Device = *req.Device
		}
		if setExpiry {
			p.ExpiresAt = expiresAt
		}
		if req.RouteMode != nil {
			p.RouteMode = *req.RouteMode
		}
		if req.Routes != nil {
			p.Routes = *req.Routes
		}
		if req.DNS != nil {
			p.DNS = dns
		}
		if model.RouteMode(p.RouteMode) == model.RouteCustom && p.Routes == "" {
			return errCustomNoRoutes
		}
		if !before.Enabled && p.Enabled && p.Expired(time.Now()) {
			return errPeerExpired
		}
		if !before.Enabled && p.Enabled {
			if c := iface.ConflictFor(*p, time.Now()); c != nil {
				return c
			}
		}
		updated = *p
		return nil
	})
	var conflict *model.IPConflict
	if errors.Is(err, errPeerExpired) || errors.As(err, &conflict) {
		jsonError(w, err, http.StatusConflict)
		return
	}
	if errors.Is(err, errCustomNoRoutes) {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	if err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	// Links can only be issued for an active peer. When the peer is inactive
	// after this change (disabled or expired), or was inactive before it
	// (e.g. expired and now given a new expires_at), any link that still
	// exists is stale and must not work again.
	if now := time.Now(); !before.Active(now) || !updated.Active(now) {
		h.revokeTokens(peerID, "patch-inactive")
	}

	h.reconcile("patch")
	jsonOK(w, updated)
}

func (h *PeersHandler) Delete(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	iface, status, err := loadPeer(h.peers, ifaceName, peerID)
	if err != nil {
		jsonError(w, err, status)
		return
	}
	pubKey := wg.FindPeer(iface, peerID).PublicKey

	if err := h.peers.DeletePeer(ifaceName, peerID); err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	if err := h.secrets.Delete(peerID); err != nil {
		slog.Warn("delete peer: remove secret", "peer", peerID, "err", err)
	}
	h.revokeTokens(peerID, "delete")
	if h.managed(ifaceName, pubKey) {
		if err := h.mgr.RemovePeer(ifaceName, pubKey); err != nil && !errors.Is(err, wg.ErrUnavailable) {
			slog.Warn("delete peer: remove from kernel", "peer", peerID, "err", err)
		}
	}
	h.syncConf(ifaceName, "delete")

	w.WriteHeader(http.StatusNoContent)
}

func (h *PeersHandler) Enable(w http.ResponseWriter, r *http.Request) {
	h.setEnabled(w, r, true)
}

func (h *PeersHandler) Disable(w http.ResponseWriter, r *http.Request) {
	h.setEnabled(w, r, false)
}

func (h *PeersHandler) setEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")
	iface, status, err := loadPeer(h.peers, ifaceName, peerID)
	if err != nil {
		jsonError(w, err, status)
		return
	}
	err = h.peers.UpdatePeer(ifaceName, peerID, func(p *model.Peer) error {
		if enabled && p.Expired(time.Now()) {
			return errPeerExpired
		}
		if enabled && !p.Enabled {
			if c := iface.ConflictFor(*p, time.Now()); c != nil {
				return c
			}
		}
		p.Enabled = enabled
		return nil
	})
	var conflict *model.IPConflict
	if errors.Is(err, errPeerExpired) || errors.As(err, &conflict) {
		jsonError(w, err, http.StatusConflict)
		return
	}
	if err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	if !enabled {
		h.revokeTokens(peerID, "disable")
	}
	h.reconcile("enable/disable")
	jsonOK(w, map[string]bool{"enabled": enabled})
}

// RotateKeys generates a new key pair for a peer (keeps same IP, invalidates old configs).
func (h *PeersHandler) RotateKeys(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	// Verify the peer exists BEFORE touching secrets — otherwise an unknown ID
	// leaves an orphaned secret behind.
	if _, status, err := loadPeer(h.peers, ifaceName, peerID); err != nil {
		jsonError(w, err, status)
		return
	}

	kp, err := wg.GenerateKeyPair()
	if err != nil {
		jsonError(w, fmt.Errorf("generate keys: %w", err), http.StatusInternalServerError)
		return
	}
	oldSecret, oldErr := h.secrets.Get(peerID)
	if oldErr != nil && !errors.Is(oldErr, store.ErrSecretNotFound) {
		// Unreadable secrets: rolling back would be impossible.
		jsonError(w, fmt.Errorf("read current keys: %w", oldErr), http.StatusInternalServerError)
		return
	}
	// A claim with the client's own key must not interleave with the
	// rotation (it would overwrite the rotated key): see keyChangeMu.
	keyChangeMu.Lock()
	defer keyChangeMu.Unlock()
	// Old links would hand out the NEW private key — revoke them first.
	h.revokeTokens(peerID, "rotate-keys")

	if err := h.secrets.Set(peerID, &model.Secret{
		PrivateKey:   kp.PrivateKey,
		PresharedKey: kp.PresharedKey,
	}); err != nil {
		jsonError(w, fmt.Errorf("store new keys: %w", err), http.StatusInternalServerError)
		return
	}

	var old model.Peer
	err = h.peers.UpdatePeer(ifaceName, peerID, func(p *model.Peer) error {
		old = *p
		p.PublicKey = kp.PublicKey
		p.KeyOrigin = ""
		return nil
	})
	if err != nil {
		// Roll back the secret so that secrets and peers.yaml stay consistent.
		if oldErr == nil {
			_ = h.secrets.Set(peerID, oldSecret)
		} else {
			_ = h.secrets.Delete(peerID)
		}
		jsonError(w, err, http.StatusInternalServerError)
		return
	}

	if old.PublicKey != "" && h.managed(ifaceName, old.PublicKey) {
		if err := h.mgr.RemovePeer(ifaceName, old.PublicKey); err != nil && !errors.Is(err, wg.ErrUnavailable) {
			slog.Warn("rotate keys: remove old key from kernel (will sync on reconcile)", "peer", peerID, "err", err)
		}
	}
	// Record the new key as managed before it reaches the kernel.
	h.syncConf(ifaceName, "rotate-keys")
	// A disabled or expired peer must stay out of the kernel, and only a
	// managed key goes there directly (see Add).
	if old.Active(time.Now()) && h.managed(ifaceName, kp.PublicKey) {
		rotated := old
		rotated.PublicKey = kp.PublicKey
		if err := h.mgr.AddPeer(ifaceName, wg.PeerConfigFor(&rotated, &model.Secret{PresharedKey: kp.PresharedKey})); err != nil {
			slog.Warn("rotate keys: wgctrl add (will sync on reconcile)", "peer", peerID, "err", err)
		}
	}

	jsonOK(w, map[string]string{
		"public_key": kp.PublicKey,
		"message":    i18n.T(i18n.Default(), "api.keys_rotated"),
	})
}

func (h *PeersHandler) GetConfig(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	iface, status, err := loadPeer(h.peers, ifaceName, peerID)
	if err != nil {
		jsonError(w, err, status)
		return
	}
	conf, peer, err := wg.ClientConfig(iface, peerID, h.secrets, h.mgr)
	if errors.Is(err, wg.ErrNoPrivateKey) && peer != nil && peer.KeyOrigin == model.KeyOriginClient {
		// The device generated its own key pair: hand out a template
		// without the private key.
		conf, peer, err = wg.ClientConfigTemplate(iface, peerID, h.secrets, h.mgr)
	}
	if err != nil {
		jsonError(w, err, configErrorStatus(err))
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, wg.ConfFileName(ifaceName, peer.Name)))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(conf))
}

// configErrorStatus maps wg.ClientConfig errors to HTTP status codes.
func configErrorStatus(err error) int {
	switch {
	case errors.Is(err, wg.ErrPeerNotFound):
		return http.StatusNotFound
	case errors.Is(err, wg.ErrNoPrivateKey):
		return http.StatusConflict
	case errors.Is(err, wg.ErrNoServerKey):
		return http.StatusServiceUnavailable
	case errors.Is(err, wg.ErrSecretsUnavailable):
		return http.StatusInternalServerError // logged by jsonError
	default:
		return http.StatusUnprocessableEntity
	}
}

func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// jsonError writes {"error": "..."}; internal errors (500) are logged and a
// generic message is returned so that file paths etc. do not leak.
func jsonError(w http.ResponseWriter, err error, code int) {
	msg := err.Error()
	if code >= http.StatusInternalServerError && code != http.StatusBadGateway && code != http.StatusServiceUnavailable {
		slog.Error("api internal error", "err", err)
		msg = "internal server error"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
