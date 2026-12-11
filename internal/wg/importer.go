package wg

import (
	"bufio"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ImportedWithoutKeyNote marks peers imported without their private key.
const ImportedWithoutKeyNote = "Importováno z běžícího WireGuard. Privátní klíč není dostupný — pro vydání nové konfigurace peer smažte a přidejte znovu."

func isZeroKey(k wgtypes.Key) bool { return k == wgtypes.Key{} }

// ImportResult describes what was imported from a running WireGuard interface.
type ImportResult struct {
	Interface    string
	Imported     []model.Peer
	SkippedPeers int // already known to wgmanage
}

// clientConf holds parsed data from a client .conf file.
type clientConf struct {
	PrivateKey   string
	PresharedKey string
	PublicKey    string // computed from PrivateKey
	Address      string
	DNS          string
	Name         string // filename without .conf
}

// ImportFromKernel reads running WireGuard interfaces and imports their state.
//
// For each interface it:
//   - Reads the server private key from the kernel and stores it encrypted.
//   - Reads Address/DNS from /etc/wireguard/<iface>.conf.
//   - Scans wgCfgDir (and wgCfgDir/clients/) for client .conf files —
//     if found, extracts the private key so the peer is fully manageable.
//   - Falls back to public-key-only import for peers without a stored .conf.
//
// Safe to call on a live system — skips peers already known to wgmanage.
func ImportFromKernel(
	peers *store.PeerStore,
	secrets *store.SecretStore,
	wgCfgDir string,
	endpoint string,
) ([]ImportResult, error) {
	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wgctrl: %w", err)
	}
	defer client.Close()

	devices, err := client.Devices()
	if err != nil {
		return nil, fmt.Errorf("list wg interfaces: %w", err)
	}
	if len(devices) == 0 {
		return nil, fmt.Errorf("no WireGuard interfaces found in kernel")
	}

	// Pre-scan all .conf files in wgCfgDir (and clients/ subdir) for client keys.
	clientConfs := scanClientConfs(wgCfgDir)
	slog.Info("import: scanned client configs", "found", len(clientConfs), "dirs", []string{wgCfgDir, filepath.Join(wgCfgDir, "clients")})

	var results []ImportResult
	for _, dev := range devices {
		res, err := importDevice(dev, peers, secrets, wgCfgDir, endpoint, clientConfs)
		if err != nil {
			slog.Error("import interface", "iface", dev.Name, "err", err)
			continue
		}
		results = append(results, *res)
	}
	return results, nil
}

func importDevice(
	dev *wgtypes.Device,
	peers *store.PeerStore,
	secrets *store.SecretStore,
	wgCfgDir string,
	endpoint string,
	clientConfs map[string]*clientConf, // pubkey → clientConf
) (*ImportResult, error) {
	ifaceName := dev.Name

	subnet, dns := parseWGConf(filepath.Join(wgCfgDir, ifaceName+".conf"))
	if subnet == "" {
		subnet = guessSubnetFromPeers(dev)
	}
	if subnet == "" {
		return nil, fmt.Errorf("cannot determine subnet for %s", ifaceName)
	}
	if endpoint == "" {
		endpoint = fmt.Sprintf("<your-server-domain>:%d", dev.ListenPort)
	}

	// Store server private key
	privKeyStr := dev.PrivateKey.String()
	if !isZeroKey(dev.PrivateKey) {
		if err := secrets.Set("server-"+ifaceName, &model.Secret{PrivateKey: privKeyStr}); err != nil {
			return nil, fmt.Errorf("store server key: %w", err)
		}
		slog.Info("import: stored server private key", "iface", ifaceName)
	}

	// Ensure interface exists in peers.yaml
	pf, err := peers.Load()
	if err != nil {
		return nil, err
	}
	if _, exists := pf.Interfaces[ifaceName]; !exists {
		iface := model.Interface{
			Name:            ifaceName,
			Subnet:          subnet,
			ListenPort:      dev.ListenPort,
			Endpoint:        endpoint,
			DNS:             dns,
			ServerPublicKey: dev.PublicKey.String(),
		}
		if err := peers.AddInterface(ifaceName, iface); err != nil {
			return nil, fmt.Errorf("create interface: %w", err)
		}
		slog.Info("import: created interface", "iface", ifaceName, "subnet", subnet)
	}

	// Build set of already-known public keys
	pf, _ = peers.Load()
	known := make(map[string]bool)
	if iface, ok := pf.Interfaces[ifaceName]; ok {
		for _, p := range iface.Peers {
			known[p.PublicKey] = true
		}
	}

	var imported []model.Peer
	skipped := 0

	for _, kp := range dev.Peers {
		pubKey := kp.PublicKey.String()
		if known[pubKey] {
			skipped++
			continue
		}
		if len(kp.AllowedIPs) == 0 {
			slog.Warn("import: peer has no allowed IPs, skipping", "pubkey", shortKey(pubKey))
			continue
		}
		// Keep every AllowedIP (site-to-site routes); the first one is the
		// peer's own tunnel address.
		ips := make([]string, 0, len(kp.AllowedIPs))
		for _, n := range kp.AllowedIPs {
			ips = append(ips, n.String())
		}
		allowedIP := strings.Join(ips, ", ")

		peer := model.Peer{
			ID:         uuid.New().String(),
			PublicKey:  pubKey,
			AllowedIPs: allowedIP,
			Enabled:    true,
			CreatedAt:  time.Now().UTC(),
		}

		sec := &model.Secret{}
		if !isZeroKey(kp.PresharedKey) {
			sec.PresharedKey = kp.PresharedKey.String()
		}
		cc, hasPrivKey := clientConfs[pubKey]
		if hasPrivKey {
			sec.PrivateKey = cc.PrivateKey
			if sec.PresharedKey == "" {
				sec.PresharedKey = cc.PresharedKey
			}
			// The file name becomes the peer name and ends up in the server
			// config as a comment — sanitize it (no newlines etc.).
			peer.Name = validate.SanitizePeerName(cc.Name, "imported-"+peer.PrimaryIP())
			peer.Notes = fmt.Sprintf("Importováno z %s.conf — plně spravováno.", peer.Name)
		} else {
			peer.Name = "imported-" + peer.PrimaryIP()
			peer.Notes = ImportedWithoutKeyNote
		}

		// Store private key and/or preshared key under the peer ID. The PSK
		// must be kept even for peers without a private key, otherwise the
		// regenerated server config drops it and the client cannot connect.
		if sec.PrivateKey != "" || sec.PresharedKey != "" {
			if err := secrets.Set(peer.ID, sec); err != nil {
				slog.Warn("import: store secret failed", "pubkey", shortKey(pubKey), "err", err)
				continue
			}
		}

		pf2, err := peers.Load()
		if err != nil {
			slog.Warn("import: failed to reload peers", "err", err)
			continue
		}
		ifacePtr, ok := pf2.Interfaces[ifaceName]
		if !ok {
			slog.Warn("import: interface not found after create", "iface", ifaceName)
			continue
		}
		if err := peers.AddPeer(ifaceName, ifacePtr, peer); err != nil {
			slog.Warn("import: add peer failed", "pubkey", shortKey(pubKey), "err", err)
			_ = secrets.Delete(peer.ID)
			continue
		}

		slog.Info("import: peer imported", "name", peer.Name, "ip", allowedIP, "private_key", hasPrivKey, "psk", sec.PresharedKey != "")
		imported = append(imported, peer)
	}

	return &ImportResult{
		Interface:    ifaceName,
		Imported:     imported,
		SkippedPeers: skipped,
	}, nil
}

// scanClientConfs scans wgCfgDir and wgCfgDir/clients/ for WireGuard client
// config files (.conf). Returns a map of publicKey → clientConf.
// Client configs are recognized by having [Interface] with PrivateKey
// and [Peer] with an Endpoint (= they connect TO somewhere, not server).
func scanClientConfs(wgCfgDir string) map[string]*clientConf {
	result := make(map[string]*clientConf)
	dirs := []string{wgCfgDir, filepath.Join(wgCfgDir, "clients")}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			cc := parseClientConf(path)
			if cc == nil {
				continue
			}
			// Compute public key from private key to use as map key
			pub, err := computePublicKey(cc.PrivateKey)
			if err != nil {
				slog.Debug("import: cannot compute pubkey from client conf", "file", e.Name(), "err", err)
				continue
			}
			cc.PublicKey = pub
			cc.Name = strings.TrimSuffix(e.Name(), ".conf")
			result[pub] = cc
			slog.Debug("import: found client conf", "file", e.Name(), "pubkey", shortKey(pub))
		}
	}
	return result
}

// parseClientConf parses a WireGuard client config file.
// Returns nil if file doesn't look like a client config (no private key).
func parseClientConf(path string) *clientConf {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	cc := &clientConf{}
	section := ""

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)

		switch section {
		case "[interface]":
			switch key {
			case "privatekey":
				if _, err := wgtypes.ParseKey(val); err != nil {
					slog.Warn("parseClientConf: invalid private key", "file", path, "err", err)
					return nil // reject the entire file
				}
				cc.PrivateKey = val
			case "address":
				cc.Address = val
			case "dns":
				cc.DNS = val
			}
		case "[peer]":
			if key == "presharedkey" {
				if _, err := wgtypes.ParseKey(val); err == nil {
					cc.PresharedKey = val
				}
			}
		}
	}

	// Must have a private key to be useful.
	if cc.PrivateKey == "" {
		return nil
	}
	return cc
}

// computePublicKey derives the WireGuard public key from a base64 private key string.
func computePublicKey(privKeyStr string) (string, error) {
	key, err := wgtypes.ParseKey(privKeyStr)
	if err != nil {
		return "", fmt.Errorf("parse private key: %w", err)
	}
	return key.PublicKey().String(), nil
}

// parseWGConf extracts Address (as network subnet) and DNS from a wg-quick config file.
func parseWGConf(path string) (subnet, dns string) {
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()

	inInterface := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			inInterface = strings.EqualFold(line, "[interface]")
			continue
		}
		if !inInterface {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "address":
			addr := strings.TrimSpace(strings.SplitN(val, ",", 2)[0])
			if p, err := netip.ParsePrefix(addr); err == nil {
				subnet = p.Masked().String()
			}
		case "dns":
			dns = strings.TrimSpace(val)
		}
	}
	return subnet, dns
}

// guessSubnetFromPeers derives a /24 subnet from the first single-host peer route.
func guessSubnetFromPeers(dev *wgtypes.Device) string {
	for _, p := range dev.Peers {
		for _, ip := range p.AllowedIPs {
			ones, bits := ip.Mask.Size()
			if ones == 32 && bits == 32 {
				if ip4 := ip.IP.To4(); ip4 != nil {
					return fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
				}
			}
		}
	}
	return ""
}
