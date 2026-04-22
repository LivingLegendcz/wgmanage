package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

type InterfacesHandler struct {
	peers    *store.PeerStore
	secrets  *store.SecretStore
	mgr      wg.ManagerIface
	wgCfgDir string
}

func NewInterfacesHandler(peers *store.PeerStore, secrets *store.SecretStore, mgr wg.ManagerIface, wgCfgDir string) *InterfacesHandler {
	return &InterfacesHandler{peers: peers, secrets: secrets, mgr: mgr, wgCfgDir: wgCfgDir}
}

func (h *InterfacesHandler) List(w http.ResponseWriter, r *http.Request) {
	pf, err := h.peers.Load()
	if err != nil {
		jsonError(w, err, 500)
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

func (h *InterfacesHandler) Add(w http.ResponseWriter, r *http.Request) {
	var req addInterfaceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, err, 400)
		return
	}
	if req.Name == "" || req.Subnet == "" || req.Endpoint == "" {
		jsonError(w, fmt.Errorf("name, subnet, and endpoint are required"), 400)
		return
	}
	if _, _, err := net.ParseCIDR(req.Subnet); err != nil {
		jsonError(w, fmt.Errorf("subnet must be valid CIDR (e.g. 10.10.0.0/24): %w", err), 400)
		return
	}
	host, portStr, err := net.SplitHostPort(req.Endpoint)
	if err != nil || host == "" {
		jsonError(w, fmt.Errorf("endpoint must be host:port (e.g. vpn.example.com:51820)"), 400)
		return
	}
	if port, err := strconv.Atoi(portStr); err != nil || port < 1 || port > 65535 {
		jsonError(w, fmt.Errorf("endpoint port must be 1-65535"), 400)
		return
	}
	if req.ListenPort == 0 {
		req.ListenPort = 51820
	}

	// Generate server key pair
	kp, err := wg.GenerateKeyPair()
	if err != nil {
		jsonError(w, err, 500)
		return
	}
	secretID := "server-" + req.Name
	if err := h.secrets.Set(secretID, &model.Secret{PrivateKey: kp.PrivateKey}); err != nil {
		jsonError(w, err, 500)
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
		jsonError(w, err, 409)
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
	jsonOK(w, iface)
}

func (h *InterfacesHandler) Status(w http.ResponseWriter, r *http.Request) {
	ifaceName := chi.URLParam(r, "iface")
	stats, err := h.mgr.Stats(ifaceName)
	if err != nil {
		jsonError(w, err, 500)
		return
	}
	jsonOK(w, stats)
}
