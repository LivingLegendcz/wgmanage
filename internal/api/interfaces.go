package api

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

type InterfacesHandler struct {
	peers   *store.PeerStore
	secrets *store.SecretStore
	recon   *wg.Reconciler
}

func NewInterfacesHandler(peers *store.PeerStore, secrets *store.SecretStore, recon *wg.Reconciler) *InterfacesHandler {
	return &InterfacesHandler{peers: peers, secrets: secrets, recon: recon}
}

func (h *InterfacesHandler) List(w http.ResponseWriter, r *http.Request) {
	pf, err := h.peers.Load()
	if err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	jsonOK(w, pf.Interfaces)
}

type addInterfaceRequest struct {
	Name       string `json:"name"`
	Subnet     string `json:"subnet"`
	ListenPort int    `json:"listen_port"`
	Endpoint   string `json:"endpoint"`
	DNS        string `json:"dns,omitempty"`
}

func (r addInterfaceRequest) validate() error {
	if r.Name == "" || r.Subnet == "" || r.Endpoint == "" {
		return fmt.Errorf("name, subnet, and endpoint are required")
	}
	if err := validate.InterfaceName(r.Name); err != nil {
		return err
	}
	if err := validate.Subnet(r.Subnet); err != nil {
		return err
	}
	if err := validate.Endpoint(r.Endpoint); err != nil {
		return err
	}
	if err := validate.DNS(r.DNS); err != nil {
		return err
	}
	if r.ListenPort != 0 {
		if err := validate.Port(strconv.Itoa(r.ListenPort)); err != nil {
			return fmt.Errorf("listen_port: %w", err)
		}
	}
	return nil
}

func (h *InterfacesHandler) Add(w http.ResponseWriter, r *http.Request) {
	var req addInterfaceRequest
	if err := decodeJSON(r, &req); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	if err := req.validate(); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	if req.ListenPort == 0 {
		req.ListenPort = 51820
	}

	// Refuse existing interfaces BEFORE generating a key: storing a new
	// server key first used to overwrite the key of a running interface.
	pf, err := h.peers.Load()
	if err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	if _, exists := pf.Interfaces[req.Name]; exists {
		jsonError(w, fmt.Errorf("interface %s already exists", req.Name), http.StatusConflict)
		return
	}
	if _, err := os.Stat(filepath.Join(h.recon.ConfigDir(), req.Name+".conf")); err == nil {
		jsonError(w, fmt.Errorf("%s.conf already exists in %s — use `wgmanage import` to take over a running interface", req.Name, h.recon.ConfigDir()), http.StatusConflict)
		return
	}
	if _, err := h.secrets.Get("server-" + req.Name); err == nil {
		jsonError(w, fmt.Errorf("a server key for %s already exists", req.Name), http.StatusConflict)
		return
	}

	kp, err := wg.GenerateKeyPair()
	if err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	iface := model.Interface{
		Name:            req.Name,
		Subnet:          req.Subnet,
		ListenPort:      req.ListenPort,
		Endpoint:        req.Endpoint,
		DNS:             req.DNS,
		ServerPublicKey: kp.PublicKey,
	}
	if err := h.peers.AddInterface(req.Name, iface); err != nil {
		jsonError(w, err, http.StatusConflict)
		return
	}
	if err := h.secrets.Set("server-"+req.Name, &model.Secret{PrivateKey: kp.PrivateKey}); err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}

	jsonOK(w, map[string]any{
		"name":              iface.Name,
		"server_public_key": kp.PublicKey,
		"subnet":            iface.Subnet,
		"endpoint":          iface.Endpoint,
	})
}

func (h *InterfacesHandler) Get(w http.ResponseWriter, r *http.Request) {
	iface, status, err := loadPeer(h.peers, chi.URLParam(r, "iface"), "")
	if err != nil {
		jsonError(w, err, status)
		return
	}
	jsonOK(w, iface)
}

func (h *InterfacesHandler) Status(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	stats, err := h.recon.Stats(ifaceName)
	if err != nil {
		jsonError(w, err, http.StatusServiceUnavailable)
		return
	}
	jsonOK(w, stats)
}
