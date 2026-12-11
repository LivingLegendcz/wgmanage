package wg

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"text/template"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
)

var (
	// ErrPeerNotFound is returned when the peer does not exist on the interface.
	ErrPeerNotFound = errors.New("peer not found")
	// ErrNoPrivateKey is returned for peers imported without their private key.
	ErrNoPrivateKey = errors.New("private key for this peer is not available (imported peer)")
	// ErrNoServerKey is returned when the server public key is unknown.
	ErrNoServerKey = errors.New("server public key unavailable")
)

var clientTmpl = template.Must(template.New("client").Parse(`[Interface]
PrivateKey = {{ .PrivateKey }}
Address = {{ .AllowedIPs }}
{{ if .DNS }}DNS = {{ .DNS }}
{{ end }}
[Peer]
PublicKey = {{ .ServerPublicKey }}
{{ if .PresharedKey }}PresharedKey = {{ .PresharedKey }}
{{ end }}Endpoint = {{ .Endpoint }}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`))

// newInterfaceTmpl is used only when no server config exists yet. An existing
// [Interface] section (with the admin's own PostUp, MTU, Address, …) is kept
// verbatim; see SyncServerConf.
var newInterfaceTmpl = template.Must(template.New("iface").Parse(`[Interface]
PrivateKey = {{ .ServerPrivateKey }}
Address = {{ .ServerIP }}/{{ .PrefixLen }}
ListenPort = {{ .ListenPort }}
{{ if .NATInterface }}PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o {{ .NATInterface }} -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o {{ .NATInterface }} -j MASQUERADE
{{ end }}`))

var peerSectionTmpl = template.Must(template.New("peers").Parse(`{{ range . }}
# {{ .Comment }}
[Peer]
PublicKey = {{ .PublicKey }}
{{ if .PresharedKey }}PresharedKey = {{ .PresharedKey }}
{{ end }}AllowedIPs = {{ .AllowedIPs }}
{{ end }}`))

type clientData struct {
	PrivateKey      string
	AllowedIPs      string
	DNS             string
	ServerPublicKey string
	PresharedKey    string
	Endpoint        string
}

type serverPeerData struct {
	Comment      string
	PublicKey    string
	PresharedKey string
	AllowedIPs   string
}

type newInterfaceData struct {
	ServerPrivateKey string
	ServerIP         string
	PrefixLen        int
	ListenPort       int
	NATInterface     string
}

// RenderClientConf renders a wg-quick client config. All values are checked
// for characters that could inject extra lines (e.g. `PostUp = …`).
func RenderClientConf(iface *model.Interface, peer *model.Peer, sec *model.Secret, serverPubKey string) (string, error) {
	if sec == nil || sec.PrivateKey == "" {
		return "", ErrNoPrivateKey
	}
	if err := validate.DNS(iface.DNS); err != nil {
		return "", err
	}
	if err := validate.Endpoint(iface.Endpoint); err != nil {
		return "", err
	}
	d := clientData{
		PrivateKey:      sec.PrivateKey,
		AllowedIPs:      peer.PrimaryAddr(),
		DNS:             iface.DNS,
		ServerPublicKey: serverPubKey,
		PresharedKey:    sec.PresharedKey,
		Endpoint:        iface.Endpoint,
	}
	for field, v := range map[string]string{
		"private key": d.PrivateKey, "address": d.AllowedIPs, "server public key": d.ServerPublicKey,
		"preshared key": d.PresharedKey,
	} {
		if err := validate.ConfValue(field, v); err != nil {
			return "", err
		}
	}
	var buf bytes.Buffer
	if err := clientTmpl.Execute(&buf, d); err != nil {
		return "", fmt.Errorf("render client config: %w", err)
	}
	return buf.String(), nil
}

// FindPeer returns the peer with the given ID on iface.
func FindPeer(iface *model.Interface, peerID string) *model.Peer {
	for i := range iface.Peers {
		if iface.Peers[i].ID == peerID {
			return &iface.Peers[i]
		}
	}
	return nil
}

// ClientConfig loads everything needed and renders the client config for one
// peer. The server public key comes from the kernel, falling back to the value
// stored in peers.yaml.
func ClientConfig(iface *model.Interface, peerID string, secrets *store.SecretStore, mgr ManagerIface) (string, *model.Peer, error) {
	peer := FindPeer(iface, peerID)
	if peer == nil {
		return "", nil, ErrPeerNotFound
	}
	sec, err := secrets.Get(peerID)
	if err != nil || sec.PrivateKey == "" {
		return "", peer, ErrNoPrivateKey
	}
	serverPubKey, err := mgr.DevicePublicKey(iface.Name)
	if err != nil || serverPubKey == "" {
		if iface.ServerPublicKey == "" {
			return "", peer, ErrNoServerKey
		}
		serverPubKey = iface.ServerPublicKey
	}
	conf, err := RenderClientConf(iface, peer, sec, serverPubKey)
	return conf, peer, err
}

// ConfFileName returns the download file name for a peer config.
func ConfFileName(ifaceName, peerName string) string {
	return ifaceName + "-" + validate.SanitizePeerName(peerName, "peer") + ".conf"
}

// SyncServerConf writes <configDir>/<ifaceName>.conf.
//
// If the file already exists, everything up to the first [Peer] section (the
// admin's [Interface] with its own Address, MTU, PostUp, …) is preserved
// verbatim and only the [Peer] sections are regenerated. A new file gets a
// minimal [Interface]; NAT rules are only added when natIface is configured.
func SyncServerConf(configDir, ifaceName string, iface *model.Interface, secrets *store.SecretStore, natIface string) error {
	if err := validate.InterfaceName(ifaceName); err != nil {
		return err
	}
	confPath := filepath.Join(configDir, ifaceName+".conf")

	var head string
	existing, err := os.ReadFile(confPath)
	switch {
	case err == nil:
		head = interfaceSection(existing)
	case os.IsNotExist(err):
	default:
		return fmt.Errorf("read %s: %w", confPath, err)
	}
	if !strings.Contains(strings.ToLower(head), "[interface]") {
		head, err = renderNewInterface(ifaceName, iface, secrets, natIface)
		if err != nil {
			return err
		}
	}

	var peers []serverPeerData
	for _, p := range iface.Peers {
		if !p.Enabled {
			continue
		}
		sd := serverPeerData{
			Comment:    p.Name,
			PublicKey:  p.PublicKey,
			AllowedIPs: p.AllowedIPs,
		}
		if validate.PeerName(p.Name) != nil {
			sd.Comment = "peer " + p.ID
		}
		if sec, err := secrets.Get(p.ID); err == nil {
			sd.PresharedKey = sec.PresharedKey
		}
		for field, v := range map[string]string{"comment": sd.Comment, "public key": sd.PublicKey, "allowed ips": sd.AllowedIPs, "preshared key": sd.PresharedKey} {
			if err := validate.ConfValue(field, v); err != nil {
				return fmt.Errorf("peer %s: %w", p.ID, err)
			}
		}
		peers = append(peers, sd)
	}

	var buf bytes.Buffer
	buf.WriteString(head)
	if err := peerSectionTmpl.Execute(&buf, peers); err != nil {
		return fmt.Errorf("render server config: %w", err)
	}

	tmp := fmt.Sprintf("%s.tmp.%d", confPath, time.Now().UnixNano())
	if err := os.WriteFile(tmp, buf.Bytes(), 0600); err != nil {
		return fmt.Errorf("write tmp conf: %w", err)
	}
	if err := os.Rename(tmp, confPath); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename conf: %w", err)
	}
	return nil
}

func renderNewInterface(ifaceName string, iface *model.Interface, secrets *store.SecretStore, natIface string) (string, error) {
	serverSec, err := secrets.Get("server-" + ifaceName)
	if err != nil {
		return "", fmt.Errorf("get server secret for %s: %w", ifaceName, err)
	}
	prefix, err := netip.ParsePrefix(iface.Subnet)
	if err != nil {
		return "", fmt.Errorf("parse subnet: %w", err)
	}
	sip, err := ServerIP(iface.Subnet)
	if err != nil {
		return "", err
	}
	if natIface != "" {
		if err := validate.InterfaceName(natIface); err != nil {
			return "", fmt.Errorf("nat interface: %w", err)
		}
	}
	if err := validate.ConfValue("server private key", serverSec.PrivateKey); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := newInterfaceTmpl.Execute(&buf, newInterfaceData{
		ServerPrivateKey: serverSec.PrivateKey,
		ServerIP:         sip,
		PrefixLen:        prefix.Bits(),
		ListenPort:       iface.ListenPort,
		NATInterface:     natIface,
	}); err != nil {
		return "", fmt.Errorf("render server interface: %w", err)
	}
	return buf.String(), nil
}

// interfaceSection returns everything before the first [Peer] header, minus
// the trailing blank and comment lines (those belong to the first peer — we
// write a `# name` comment above every [Peer]).
func interfaceSection(conf []byte) string {
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(conf))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.EqualFold(strings.TrimSpace(line), "[peer]") {
			break
		}
		lines = append(lines, line)
	}
	for len(lines) > 0 {
		t := strings.TrimSpace(lines[len(lines)-1])
		if t == "" || strings.HasPrefix(t, "#") {
			lines = lines[:len(lines)-1]
			continue
		}
		break
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}
