package api

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"

	"github.com/LivingLegendcz/wgmanage/internal/i18n"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/go-chi/chi/v5"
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
	// Default route mode of client configs and extra networks behind the
	// server (see model.RouteMode).
	RouteMode string `json:"route_mode,omitempty"`
	Routes    string `json:"routes,omitempty"`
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
	if err := model.ValidateRouteMode(r.RouteMode); err != nil {
		return err
	}
	if model.RouteMode(r.RouteMode) == model.RouteCustom {
		return fmt.Errorf("route_mode custom is only available per peer")
	}
	if _, err := model.NormalizeRoutes(r.Routes); err != nil {
		return fmt.Errorf("routes: %w", err)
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
	routes, _ := model.NormalizeRoutes(req.Routes) // validated above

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
	if err := checkCollisions(pf, req.Subnet, req.ListenPort); err != nil {
		jsonError(w, err, http.StatusConflict)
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
		RouteMode:       req.RouteMode,
		Routes:          routes,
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

	// The service cannot write /etc/wireguard (root-owned); it only writes
	// the peers file. Root creates the wg-quick config once.
	if err := h.recon.SyncConf(req.Name); err != nil {
		slog.Warn("write peers file of new interface", "iface", req.Name, "err", err)
	}
	jsonOK(w, map[string]any{
		"name":              iface.Name,
		"server_public_key": kp.PublicKey,
		"subnet":            iface.Subnet,
		"endpoint":          iface.Endpoint,
		"next_step":         fmt.Sprintf("sudo wgmanage interface setup -i %s && sudo systemctl enable --now wg-quick@%s", iface.Name, iface.Name),
	})
}

// checkCollisions refuses a subnet that overlaps an existing interface or a
// listen port that is already used: wg-quick up would fail later.
func checkCollisions(pf *store.PeersFile, subnet string, port int) error {
	newNet, err := netip.ParsePrefix(subnet)
	if err != nil {
		return err
	}
	for name, iface := range pf.Interfaces {
		if n, err := netip.ParsePrefix(iface.Subnet); err == nil && n.Overlaps(newNet) {
			return fmt.Errorf("subnet %s overlaps %s of interface %s", subnet, iface.Subnet, name)
		}
		if iface.ListenPort == port {
			return fmt.Errorf("listen_port %d is already used by interface %s", port, name)
		}
	}
	return nil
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

type patchInterfaceRequest struct {
	DNS       *string `json:"dns,omitempty"`
	RouteMode *string `json:"route_mode,omitempty"`
	Routes    *string `json:"routes,omitempty"`
}

// Patch changes the settings that only go into client configs: DNS, the
// default route mode and the networks behind the server. Existing clients
// keep their config until they download a new one.
func (h *InterfacesHandler) Patch(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "iface")
	var req patchInterfaceRequest
	if err := decodeJSON(r, &req); err != nil {
		jsonError(w, err, http.StatusBadRequest)
		return
	}
	if req.DNS != nil {
		if err := validate.DNS(*req.DNS); err != nil {
			jsonError(w, err, http.StatusBadRequest)
			return
		}
	}
	if req.RouteMode != nil {
		if err := model.ValidateRouteMode(*req.RouteMode); err != nil {
			jsonError(w, err, http.StatusBadRequest)
			return
		}
		if model.RouteMode(*req.RouteMode) == model.RouteCustom {
			jsonError(w, fmt.Errorf("route_mode custom is only available per peer"), http.StatusBadRequest)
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
	var out model.Interface
	found := false
	err := h.peers.SaveBatch(func(pf *store.PeersFile) bool {
		iface, ok := pf.Interfaces[name]
		if !ok {
			return false
		}
		found = true
		if req.DNS != nil {
			iface.DNS = *req.DNS
		}
		if req.RouteMode != nil {
			iface.RouteMode = *req.RouteMode
		}
		if req.Routes != nil {
			iface.Routes = *req.Routes
		}
		out = *iface
		return true
	})
	if err != nil {
		jsonError(w, err, http.StatusInternalServerError)
		return
	}
	if !found {
		jsonError(w, fmt.Errorf("interface %s not found", name), http.StatusNotFound)
		return
	}
	jsonOK(w, out)
}

// RouteModes returns the route modes with their explanations (for the UI),
// in the language given by ?lang= (default: server.language).
func RouteModes(w http.ResponseWriter, r *http.Request) {
	l, ok := i18n.Parse(r.URL.Query().Get("lang"))
	if !ok {
		l = i18n.Default()
	}
	jsonOK(w, map[string]any{"default": model.DefaultRouteMode, "modes": model.AllRouteModeInfoIn(l)})
}
