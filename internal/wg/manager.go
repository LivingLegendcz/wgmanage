package wg

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Manager struct {
	mu     sync.RWMutex
	client *wgctrl.Client
}

func NewManager() (*Manager, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wgctrl: %w", err)
	}
	return &Manager{client: c}, nil
}

func (m *Manager) Close() error {
	return m.client.Close()
}

type PeerConfig struct {
	PublicKey    string
	PresharedKey string // empty = remove any PSK from the kernel peer
	AllowedIP    string // e.g. "10.10.0.5/32" or a comma separated list
	Endpoint     string // optional host:port (site-to-site peers)
	Keepalive    int    // seconds; 0 = DefaultKeepalive
}

// PeerConfigFor builds the kernel configuration of a declared peer.
func PeerConfigFor(p *model.Peer, sec *model.Secret) PeerConfig {
	pc := PeerConfig{PublicKey: p.PublicKey, AllowedIP: p.AllowedIPs, Endpoint: p.Endpoint, Keepalive: peerKeepalive(p)}
	if sec != nil {
		pc.PresharedKey = sec.PresharedKey
	}
	return pc
}

func (m *Manager) AddPeer(iface string, pc PeerConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	pub, err := wgtypes.ParseKey(pc.PublicKey)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}

	keepalive := pc.Keepalive
	if keepalive <= 0 {
		keepalive = DefaultKeepalive
	}
	cfg := wgtypes.PeerConfig{
		PublicKey:                   pub,
		ReplaceAllowedIPs:           true,
		PersistentKeepaliveInterval: durationPtr(time.Duration(keepalive) * time.Second),
		PresharedKey:                &wgtypes.Key{}, // zero key removes a PSK
	}

	if pc.PresharedKey != "" {
		psk, err := wgtypes.ParseKey(pc.PresharedKey)
		if err != nil {
			return fmt.Errorf("parse preshared key: %w", err)
		}
		cfg.PresharedKey = &psk
	}
	if pc.Endpoint != "" {
		ep, err := net.ResolveUDPAddr("udp", pc.Endpoint)
		if err != nil {
			return fmt.Errorf("resolve endpoint %s: %w", pc.Endpoint, err)
		}
		cfg.Endpoint = ep
	}

	for _, part := range strings.Split(pc.AllowedIP, ",") {
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(part))
		if err != nil {
			return fmt.Errorf("parse allowed IP %s: %w", part, err)
		}
		cfg.AllowedIPs = append(cfg.AllowedIPs, *ipNet)
	}

	return m.client.ConfigureDevice(iface, wgtypes.Config{Peers: []wgtypes.PeerConfig{cfg}})
}

func (m *Manager) RemovePeer(iface, pubKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	pub, err := wgtypes.ParseKey(pubKey)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}
	return m.client.ConfigureDevice(iface, wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{PublicKey: pub, Remove: true}},
	})
}

type PeerStats struct {
	PublicKey     string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64

	// Kernel configuration, used by the reconciler to detect drift.
	// Not part of the API output.
	AllowedIPs   []string      `json:"-"`
	PresharedKey string        `json:"-"`
	Keepalive    time.Duration `json:"-"`
	Endpoint     string        `json:"-"`
}

func (m *Manager) Stats(iface string) ([]PeerStats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	dev, err := m.client.Device(iface)
	if err != nil {
		return nil, fmt.Errorf("get device %s: %w", iface, err)
	}
	out := make([]PeerStats, len(dev.Peers))
	for i, p := range dev.Peers {
		out[i] = PeerStats{
			PublicKey:     p.PublicKey.String(),
			LastHandshake: p.LastHandshakeTime,
			RxBytes:       p.ReceiveBytes,
			TxBytes:       p.TransmitBytes,
			Keepalive:     p.PersistentKeepaliveInterval,
		}
		if !isZeroKey(p.PresharedKey) {
			out[i].PresharedKey = p.PresharedKey.String()
		}
		if p.Endpoint != nil {
			out[i].Endpoint = p.Endpoint.String()
		}
		for _, n := range p.AllowedIPs {
			out[i].AllowedIPs = append(out[i].AllowedIPs, n.String())
		}
	}
	return out, nil
}

// DevicePublicKey returns the server's WireGuard public key for the given interface.
func (m *Manager) DevicePublicKey(iface string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	dev, err := m.client.Device(iface)
	if err != nil {
		return "", fmt.Errorf("get device %s: %w", iface, err)
	}
	return dev.PublicKey.String(), nil
}

func (m *Manager) SetServerKey(iface, privateKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	priv, err := wgtypes.ParseKey(privateKey)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}
	return m.client.ConfigureDevice(iface, wgtypes.Config{PrivateKey: &priv})
}

func durationPtr(d time.Duration) *time.Duration { return &d }
