package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

type PeersHandler struct {
	peers   *store.PeerStore
	secrets *store.SecretStore
	mgr     wg.ManagerIface
	recon   *wg.Reconciler
	wgCfgDir string
}

func NewPeersHandler(peers *store.PeerStore, secrets *store.SecretStore, mgr wg.ManagerIface, recon *wg.Reconciler, wgCfgDir string) *PeersHandler {
	return &PeersHandler{peers: peers, secrets: secrets, mgr: mgr, recon: recon, wgCfgDir: wgCfgDir}
}

func (h *PeersHandler) List(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	pf, err := h.peers.Load()
	if err != nil {
		jsonError(w, err, 500)
		return
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		jsonError(w, fmt.Errorf("interface %s not found", ifaceName), 404)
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
	}
	out := make([]peerResp, len(iface.Peers))
	for i, p := range iface.Peers {
		pr := peerResp{Peer: p}
		if s, ok := statsMap[p.PublicKey]; ok && !s.LastHandshake.IsZero() {
			pr.LastHandshake = &s.LastHandshake
			pr.RxBytes = s.RxBytes
			pr.TxBytes = s.TxBytes
			pr.Online = time.Since(s.LastHandshake) < 3*time.Minute
		}
		if _, err := h.secrets.Get(p.ID); err == nil {
			pr.HasPrivateKey = true
		}
		out[i] = pr
	}
	jsonOK(w, out)
}

type addPeerRequest struct {
	Name      string     `json:"name"`
	Notes     string     `json:"notes"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func (h *PeersHandler) Add(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	var req addPeerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, err, 400)
		return
	}
	if err := validatePeerName(req.Name); err != nil {
		jsonError(w, err, 400)
		return
	}

	kp, err := wg.GenerateKeyPair()
	if err != nil {
		jsonError(w, err, 500)
		return
	}

	peer := model.Peer{
		ID:        uuid.New().String(),
		Name:      req.Name,
		PublicKey: kp.PublicKey,
		Enabled:   true,
		ExpiresAt: req.ExpiresAt,
		CreatedAt: time.Now().UTC(),
		Notes:     req.Notes,
	}

	if err := h.secrets.Set(peer.ID, &model.Secret{
		PrivateKey:   kp.PrivateKey,
		PresharedKey: kp.PresharedKey,
	}); err != nil {
		jsonError(w, fmt.Errorf("store secret: %w", err), 500)
		return
	}

	// AddPeerAutoIP allocates the next free IP and saves atomically —
	// prevents IP collisions under concurrent requests.
	allocatedIP, err := h.peers.AddPeerAutoIP(ifaceName, peer)
	if err != nil {
		_ = h.secrets.Delete(peer.ID) // rollback secret
		jsonError(w, fmt.Errorf("store peer: %w", err), 500)
		return
	}
	peer.AllowedIPs = allocatedIP

	if err := h.mgr.AddPeer(ifaceName, wg.PeerConfig{
		PublicKey:    kp.PublicKey,
		PresharedKey: kp.PresharedKey,
		AllowedIP:    allocatedIP,
	}); err != nil {
		slog.Warn("wgctrl add peer (will sync on reconcile)", "peer", peer.Name, "err", err)
	}

	if pf2, err := h.peers.Load(); err == nil {
		if iface2, ok := pf2.Interfaces[ifaceName]; ok {
			if err := wg.SyncServerConf(h.wgCfgDir, ifaceName, iface2, h.secrets); err != nil {
				slog.Warn("sync server conf after add", "iface", ifaceName, "err", err)
			}
		}
	}

	jsonOK(w, peer)
}

func (h *PeersHandler) Get(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	pf, err := h.peers.Load()
	if err != nil {
		jsonError(w, err, 500)
		return
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		jsonError(w, fmt.Errorf("interface %s not found", ifaceName), 404)
		return
	}
	for _, p := range iface.Peers {
		if p.ID == peerID {
			jsonOK(w, p)
			return
		}
	}
	jsonError(w, fmt.Errorf("peer not found"), 404)
}

type patchPeerRequest struct {
	Name      *string    `json:"name,omitempty"`
	Enabled   *bool      `json:"enabled,omitempty"`
	Notes     *string    `json:"notes,omitempty"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (h *PeersHandler) Patch(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")
	var req patchPeerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, err, 400)
		return
	}

	var updated model.Peer
	err := h.peers.UpdatePeer(ifaceName, peerID, func(p *model.Peer) error {
		if req.Name != nil {
			if err := validatePeerName(*req.Name); err != nil {
				return err
			}
			p.Name = *req.Name
		}
		if req.Enabled != nil {
			p.Enabled = *req.Enabled
		}
		if req.Notes != nil {
			p.Notes = *req.Notes
		}
		p.ExpiresAt = req.ExpiresAt // nil = unlimited (explicit null in JSON clears expiry)
		updated = *p
		return nil
	})
	if err != nil {
		jsonError(w, err, 404)
		return
	}

	// Sync kernel state
	_ = h.recon.Reconcile()

	jsonOK(w, updated)
}

func (h *PeersHandler) Delete(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	// Get public key before deleting
	pf, err := h.peers.Load()
	if err != nil {
		jsonError(w, err, 500)
		return
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		jsonError(w, fmt.Errorf("interface not found"), 404)
		return
	}
	var pubKey string
	for _, p := range iface.Peers {
		if p.ID == peerID {
			pubKey = p.PublicKey
			break
		}
	}
	if pubKey == "" {
		jsonError(w, fmt.Errorf("peer not found"), 404)
		return
	}

	if err := h.peers.DeletePeer(ifaceName, peerID); err != nil {
		jsonError(w, err, 500)
		return
	}
	if err := h.secrets.Delete(peerID); err != nil {
		// Non-fatal — peer is already removed from yaml
		_ = err
	}
	if err := h.mgr.RemovePeer(ifaceName, pubKey); err != nil {
		// Non-fatal if wg interface doesn't have the peer
		_ = err
	}

	pf2, _ := h.peers.Load()
	if pf2 != nil {
		if iface2, ok := pf2.Interfaces[ifaceName]; ok {
			_ = wg.SyncServerConf(h.wgCfgDir, ifaceName, iface2, h.secrets)
		}
	}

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
	err := h.peers.UpdatePeer(ifaceName, peerID, func(p *model.Peer) error {
		p.Enabled = enabled
		return nil
	})
	if err != nil {
		jsonError(w, err, 404)
		return
	}
	_ = h.recon.Reconcile()
	jsonOK(w, map[string]bool{"enabled": enabled})
}

// RotateKeys generates a new key pair for a peer (keeps same IP, invalidates old configs).
func (h *PeersHandler) RotateKeys(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	kp, err := wg.GenerateKeyPair()
	if err != nil {
		jsonError(w, fmt.Errorf("generate keys: %w", err), 500)
		return
	}

	// secrets.Set FIRST — if it fails, yaml is unchanged (no broken state)
	if err := h.secrets.Set(peerID, &model.Secret{
		PrivateKey:   kp.PrivateKey,
		PresharedKey: kp.PresharedKey,
	}); err != nil {
		jsonError(w, fmt.Errorf("store new keys: %w", err), 500)
		return
	}

	var oldPubKey string
	var allowedIP string
	err = h.peers.UpdatePeer(ifaceName, peerID, func(p *model.Peer) error {
		oldPubKey = p.PublicKey
		allowedIP = p.AllowedIPs
		p.PublicKey = kp.PublicKey
		return nil
	})
	if err != nil {
		jsonError(w, err, 404)
		return
	}

	// Re-add peer in kernel with new public key
	if oldPubKey != "" {
		_ = h.mgr.RemovePeer(ifaceName, oldPubKey)
	}
	if err := h.mgr.AddPeer(ifaceName, wg.PeerConfig{
		PublicKey:    kp.PublicKey,
		PresharedKey: kp.PresharedKey,
		AllowedIP:    allowedIP,
	}); err != nil {
		slog.Warn("rotate keys: wgctrl add (will sync on reconcile)", "peer", peerID, "err", err)
	}

	if pf2, err := h.peers.Load(); err == nil {
		if iface2, ok := pf2.Interfaces[ifaceName]; ok {
			_ = wg.SyncServerConf(h.wgCfgDir, ifaceName, iface2, h.secrets)
		}
	}

	jsonOK(w, map[string]string{
		"public_key": kp.PublicKey,
		"message":    "Klíče obnoveny. Uživatel si musí stáhnout novou konfiguraci.",
	})
}

func (h *PeersHandler) GetConfig(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	peerID := chi.URLParam(r, "peer")

	conf, name, err := h.renderConf(ifaceName, peerID)
	if err != nil {
		jsonError(w, err, 404)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="wg0-%s.conf"`, name))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(conf))
}

func (h *PeersHandler) renderConf(ifaceName, peerID string) (string, string, error) {
	pf, err := h.peers.Load()
	if err != nil {
		return "", "", err
	}
	iface, ok := pf.Interfaces[ifaceName]
	if !ok {
		return "", "", fmt.Errorf("interface %s not found", ifaceName)
	}
	var peer *model.Peer
	for i := range iface.Peers {
		if iface.Peers[i].ID == peerID {
			peer = &iface.Peers[i]
			break
		}
	}
	if peer == nil {
		return "", "", fmt.Errorf("peer not found")
	}
	sec, err := h.secrets.Get(peerID)
	if err != nil {
		return "", "", fmt.Errorf("get secret: %w", err)
	}
	serverPubKey, err := h.mgr.DevicePublicKey(ifaceName)
	if err != nil {
		// Fallback: use stored public key from peers.yaml
		if iface.ServerPublicKey != "" {
			serverPubKey = iface.ServerPublicKey
		} else {
			return "", "", fmt.Errorf("get server public key: %w", err)
		}
	}
	conf, err := wg.RenderClientConf(iface, peer, sec, serverPubKey)
	return conf, peer.Name, err
}

func validatePeerName(name string) error {
	if name == "" {
		return fmt.Errorf("name is required")
	}
	if len(name) > 64 {
		return fmt.Errorf("name must be 64 characters or fewer")
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' && r != '.' && r != ' ' {
			return fmt.Errorf("name contains invalid character %q (allowed: letters, digits, - _ . space)", r)
		}
	}
	return nil
}

func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, err error, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
