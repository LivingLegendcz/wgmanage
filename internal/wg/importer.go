package wg

import (
	"bufio"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
	"github.com/google/uuid"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ImportedWithoutKeyNote marks peers imported without their private key.
const ImportedWithoutKeyNote = "Imported from the running WireGuard. The private key is not available: to issue a new configuration, delete the peer and add it again."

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
		ep := EndpointFor(endpoint, dev.ListenPort, len(devices) == 1)
		res, err := importDevice(dev, peers, secrets, wgCfgDir, ep, clientConfs)
		if err != nil {
			slog.Error("import interface", "iface", dev.Name, "err", err)
			continue
		}
		// Import takes the kernel peers over on purpose: record the keys
		// that are now declared as managed, otherwise they would be treated
		// as hand-configured peers and left alone.
		if pf, err := peers.Load(); err == nil {
			if iface, ok := pf.Interfaces[dev.Name]; ok {
				declared := map[string]bool{}
				for _, p := range iface.Peers {
					declared[p.PublicKey] = true
				}
				var keys []string
				for _, p := range dev.Peers {
					if k := p.PublicKey.String(); declared[k] {
						keys = append(keys, k)
					}
				}
				if err := AddManagedKeys(filepath.Dir(peers.Path()), dev.Name, keys); err != nil {
					slog.Error("import: record managed keys", "iface", dev.Name, "err", err)
				}
			}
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

	sc := parseWGConf(filepath.Join(wgCfgDir, ifaceName+".conf"))
	subnet := sc.Subnet
	if subnet == "" {
		subnet = guessSubnetFromPeers(dev)
	}
	if subnet == "" {
		return nil, fmt.Errorf("cannot determine subnet for %s", ifaceName)
	}
	if err := validate.Subnet(subnet); err != nil {
		return nil, fmt.Errorf("interface %s: %w — wgmanage manages subnets from /%d (IPv4) or /%d (IPv6) up", ifaceName, err, validate.MinIPv4PrefixLen, validate.MinIPv6PrefixLen)
	}
	dns := sc.DNS
	if err := validate.DNS(dns); err != nil {
		slog.Warn("import: DNS from server config is not usable in client configs, ignoring", "iface", ifaceName, "dns", dns, "err", err)
		dns = ""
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
			Address:         sc.Address,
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
		// Site-to-site peers: keep the Endpoint/PersistentKeepalive declared
		// in the server config (the kernel endpoint of road warriors roams
		// and is deliberately not stored).
		if sp, ok := sc.Peers[pubKey]; ok {
			if sp.Endpoint != "" && validate.Endpoint(sp.Endpoint) == nil {
				peer.Endpoint = sp.Endpoint
			}
			peer.PersistentKeepalive = sp.Keepalive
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
			peer.Name = validate.SanitizePeerName(cc.Name, "imported-"+primaryIP(peer, subnet))
			peer.Notes = fmt.Sprintf("Imported from %s.conf, fully managed.", peer.Name)
		} else {
			peer.Name = validate.SanitizePeerName("imported-"+primaryIP(peer, subnet), "imported")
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

// serverConf holds what the importer needs from a wg-quick server config.
type serverConf struct {
	Subnet  string // network of the first Address
	Address string // server's own address with prefix, e.g. 10.10.0.254/24
	DNS     string
	Peers   map[string]serverConfPeer // by public key
}

type serverConfPeer struct {
	Endpoint  string
	Keepalive int
}

// parseWGConf extracts Address, DNS and per-peer Endpoint/PersistentKeepalive
// from a wg-quick config file.
func parseWGConf(path string) serverConf {
	sc := serverConf{Peers: map[string]serverConfPeer{}}
	f, err := os.Open(path)
	if err != nil {
		return sc
	}
	defer f.Close()

	section := ""
	var cur struct {
		pub string
		p   serverConfPeer
	}
	flush := func() {
		if section == "[peer]" && cur.pub != "" {
			sc.Peers[cur.pub] = cur.p
		}
		cur.pub, cur.p = "", serverConfPeer{}
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			flush()
			section = strings.ToLower(line)
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		switch section {
		case "[interface]":
			switch key {
			case "address":
				addr := strings.TrimSpace(strings.SplitN(val, ",", 2)[0])
				if p, err := netip.ParsePrefix(addr); err == nil {
					sc.Subnet = p.Masked().String()
					sc.Address = p.String()
				}
			case "dns":
				sc.DNS = val
			}
		case "[peer]":
			switch key {
			case "publickey":
				cur.pub = val
			case "endpoint":
				cur.p.Endpoint = val
			case "persistentkeepalive":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
					cur.p.Keepalive = n
				}
			}
		}
	}
	flush()
	return sc
}

// primaryIP returns the peer's tunnel IP inside subnet (without prefix).
func primaryIP(p model.Peer, subnet string) string {
	a := p.PrimaryAddrIn(subnet)
	if i := strings.IndexByte(a, '/'); i >= 0 {
		return a[:i]
	}
	return a
}

// EndpointFor builds the WireGuard endpoint for an interface listening on
// listenPort from a host or host:port hint. The port of the interface is
// used unless the hint has an explicit port and there is a single interface
// (one hint must not give wg0 and wg1 the same port). IPv6 hosts get
// brackets. Empty hint → placeholder that `serve` replaces later.
func EndpointFor(hint string, listenPort int, single bool) string {
	port := strconv.Itoa(listenPort)
	if hint == "" {
		return "<your-server-domain>:" + port
	}
	host, p, err := net.SplitHostPort(hint)
	if err != nil {
		host = strings.Trim(hint, "[]")
	} else if single && p != "" {
		port = p
	}
	return net.JoinHostPort(host, port)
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
