package wg

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"text/template"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
)

const clientTmpl = `[Interface]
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
`

const serverTmpl = `[Interface]
PrivateKey = {{ .ServerPrivateKey }}
Address = {{ .ServerIP }}/{{ .PrefixLen }}
ListenPort = {{ .ListenPort }}
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE
{{ range .Peers }}
# {{ .Name }}
[Peer]
PublicKey = {{ .PublicKey }}
{{ if .PresharedKey }}PresharedKey = {{ .PresharedKey }}
{{ end }}AllowedIPs = {{ .AllowedIPs }}
{{ end }}`

type clientData struct {
	PrivateKey      string
	AllowedIPs      string
	DNS             string
	ServerPublicKey string
	PresharedKey    string
	Endpoint        string
}

type serverPeerData struct {
	Name         string
	PublicKey    string
	PresharedKey string
	AllowedIPs   string
}

type serverData struct {
	ServerPrivateKey string
	ServerIP         string
	PrefixLen        int
	ListenPort       int
	Peers            []serverPeerData
}

func RenderClientConf(iface *model.Interface, peer *model.Peer, sec *model.Secret, serverPubKey string) (string, error) {
	tmpl, err := template.New("client").Parse(strings.TrimSpace(clientTmpl) + "\n")
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, clientData{
		PrivateKey:      sec.PrivateKey,
		AllowedIPs:      peer.AllowedIPs,
		DNS:             iface.DNS,
		ServerPublicKey: serverPubKey,
		PresharedKey:    sec.PresharedKey,
		Endpoint:        iface.Endpoint,
	}); err != nil {
		return "", fmt.Errorf("render client config: %w", err)
	}
	return buf.String(), nil
}

func SyncServerConf(configDir, ifaceName string, iface *model.Interface, secrets *store.SecretStore) error {
	serverSec, err := secrets.Get("server-" + ifaceName)
	if err != nil {
		return fmt.Errorf("get server secret for %s: %w", ifaceName, err)
	}

	prefix, err := netip.ParsePrefix(iface.Subnet)
	if err != nil {
		return fmt.Errorf("parse subnet: %w", err)
	}
	prefix = prefix.Masked()

	sip, err := ServerIP(iface.Subnet)
	if err != nil {
		return err
	}

	var peers []serverPeerData
	for _, p := range iface.Peers {
		if !p.Enabled {
			continue
		}
		sd := serverPeerData{
			Name:       p.Name,
			PublicKey:  p.PublicKey,
			AllowedIPs: p.AllowedIPs,
		}
		if sec, err := secrets.Get(p.ID); err == nil {
			sd.PresharedKey = sec.PresharedKey
		}
		peers = append(peers, sd)
	}

	tmpl, err := template.New("server").Parse(strings.TrimSpace(serverTmpl) + "\n")
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, serverData{
		ServerPrivateKey: serverSec.PrivateKey,
		ServerIP:         sip,
		PrefixLen:        prefix.Bits(),
		ListenPort:       iface.ListenPort,
		Peers:            peers,
	}); err != nil {
		return fmt.Errorf("render server config: %w", err)
	}

	confPath := filepath.Join(configDir, ifaceName+".conf")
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
