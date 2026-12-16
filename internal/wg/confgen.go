package wg

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/i18n"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/safefile"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var (
	// ErrPeerNotFound is returned when the peer does not exist on the interface.
	ErrPeerNotFound = errors.New("peer not found")
	// ErrNoPrivateKey is returned for peers imported without their private key.
	ErrNoPrivateKey = errors.New("private key for this peer is not available (imported peer)")
	// ErrNoServerKey is returned when the server public key is unknown.
	ErrNoServerKey = errors.New("server public key unavailable")
	// ErrSecretsUnavailable means peers-secrets.yaml could not be read or
	// decrypted (permissions, wrong master_secret). Never treat it as "no key".
	ErrSecretsUnavailable = errors.New("secrets unavailable")
)

// DefaultKeepalive is the PersistentKeepalive the server uses for peers that
// do not declare their own.
const DefaultKeepalive = 25

var clientTmpl = template.Must(template.New("client").Parse(`[Interface]
PrivateKey = {{ .PrivateKey }}
Address = {{ .AllowedIPs }}
{{ if .DNS }}DNS = {{ .DNS }}
{{ end }}
[Peer]
PublicKey = {{ .ServerPublicKey }}
{{ if .PresharedKey }}PresharedKey = {{ .PresharedKey }}
{{ end }}Endpoint = {{ .Endpoint }}
{{ range .ModeComment }}# {{ . }}
{{ end }}AllowedIPs = {{ .ClientAllowedIPs }}
PersistentKeepalive = 25
`))

type clientData struct {
	PrivateKey      string
	AllowedIPs      string
	DNS             string
	ServerPublicKey string
	PresharedKey    string
	Endpoint        string
	// ClientAllowedIPs: networks the client sends into the tunnel (route mode).
	ClientAllowedIPs string
	ModeComment      []string
}

// RenderClientConf renders a wg-quick client config. Every value is checked
// with validate.ConfValue right before rendering, independent of where it
// came from, so that nothing can add an extra line (e.g. `PostUp = …`, which
// wg-quick runs as root on the client).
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
		AllowedIPs:      peer.PrimaryAddrIn(iface.Subnet),
		DNS:             strings.TrimSpace(iface.DNS),
		ServerPublicKey: serverPubKey,
		PresharedKey:    sec.PresharedKey,
		Endpoint:        iface.Endpoint,
	}
	allowed, err := iface.ClientAllowedIPs(peer, time.Now())
	if err != nil {
		return "", err
	}
	d.ClientAllowedIPs = allowed
	l := i18n.Default()
	info := iface.EffectiveRouteMode(peer).InfoIn(l)
	d.ModeComment = []string{i18n.T(l, "conf.mode", info.Label, info.Mode), info.Summary}
	for _, c := range d.ModeComment {
		if err := validate.ConfValue("comment", strings.ReplaceAll(c, "#", "")); err != nil {
			return "", err
		}
	}
	for field, v := range map[string]string{
		"private key": d.PrivateKey, "address": d.AllowedIPs, "server public key": d.ServerPublicKey,
		"preshared key": d.PresharedKey, "dns": d.DNS, "allowed ips": d.ClientAllowedIPs,
		// IPv6 endpoints are written as [addr]:port; the brackets are fine here.
		"endpoint": strings.NewReplacer("[", "", "]", "").Replace(d.Endpoint),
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
	switch {
	case errors.Is(err, store.ErrSecretNotFound):
		return "", peer, ErrNoPrivateKey
	case err != nil:
		return "", peer, fmt.Errorf("%w: %v", ErrSecretsUnavailable, err)
	case sec.PrivateKey == "":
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

// TemplatePrivateKey is the placeholder in a config template. wg-quick
// refuses it, so a template cannot be used by mistake without the real key.
const TemplatePrivateKey = "<PASTE-THE-DEVICE-PRIVATE-KEY-HERE>"

// ErrNotClientKey is returned for a config template of a peer whose private
// key the server knows (or that was imported without a key).
var ErrNotClientKey = errors.New("config template is only available for peers whose key pair was generated by the device")

// ClientConfigTemplate renders the client config of a peer that brought its
// own key pair (KeyOriginClient): everything but the private key, which only
// the device knows, with TemplatePrivateKey in its place. The preshared key
// is included: it is the server's secret for this peer, not the device's.
func ClientConfigTemplate(iface *model.Interface, peerID string, secrets *store.SecretStore, mgr ManagerIface) (string, *model.Peer, error) {
	peer := FindPeer(iface, peerID)
	if peer == nil {
		return "", nil, ErrPeerNotFound
	}
	if peer.KeyOrigin != model.KeyOriginClient {
		return "", peer, ErrNotClientKey
	}
	sec, err := secrets.Get(peerID)
	switch {
	case errors.Is(err, store.ErrSecretNotFound):
		sec = &model.Secret{}
	case err != nil:
		return "", peer, fmt.Errorf("%w: %v", ErrSecretsUnavailable, err)
	}
	serverPubKey, err := mgr.DevicePublicKey(iface.Name)
	if err != nil || serverPubKey == "" {
		if iface.ServerPublicKey == "" {
			return "", peer, ErrNoServerKey
		}
		serverPubKey = iface.ServerPublicKey
	}
	if _, err := ParsePublicKey(peer.PublicKey); err != nil {
		return "", peer, err // goes into a comment line below
	}
	tmpl := *sec
	tmpl.PrivateKey = TemplatePrivateKey
	conf, err := RenderClientConf(iface, peer, &tmpl, serverPubKey)
	if err != nil {
		return "", peer, err
	}
	return "# " + i18n.T(i18n.Default(), "conf.template") + "\n" +
		"# " + peer.PublicKey + " (wg genkey | tee priv | wg pubkey).\n" + conf, peer, nil
}

// ConfFileName returns the download file name for a peer config.
func ConfFileName(ifaceName, peerName string) string {
	return ifaceName + "-" + validate.SanitizePeerName(peerName, "peer") + ".conf"
}

// ── server side ────────────────────────────────────────────────────────────
//
// The service never writes a file that root executes. It only writes
// <data_dir>/<iface>.peers in the `wg setconf` format, which has no hooks
// (PostUp etc. do not exist there). The root-owned /etc/wireguard/<iface>.conf
// loads it with `PostUp = wg addconf %i <data_dir>/<iface>.peers`; that file
// is written once by `wgmanage interface setup` running as root.

// PeersFilePath returns the path of the peer-only file for an interface.
func PeersFilePath(dataDir, ifaceName string) string {
	return filepath.Join(dataDir, ifaceName+".peers")
}

// ManagedKeysPath returns the file that lists the public keys wgmanage
// manages on ifaceName (see Reconciler.rememberManaged).
func ManagedKeysPath(dataDir, ifaceName string) string {
	return filepath.Join(dataDir, ifaceName+".managed")
}

// WriteManagedKeys writes the managed-keys file of ifaceName atomically.
func WriteManagedKeys(dataDir, ifaceName string, data []byte) error {
	if err := validate.InterfaceName(ifaceName); err != nil {
		return err
	}
	return store.AtomicWriteBytes(ManagedKeysPath(dataDir, ifaceName), data, 0600)
}

// ForeignKeysPath returns the file that lists the public keys of the
// hand-configured peers last seen in the kernel on ifaceName.
func ForeignKeysPath(dataDir, ifaceName string) string {
	return filepath.Join(dataDir, ifaceName+".foreign")
}

// WriteForeignKeys writes the foreign-keys file of ifaceName atomically.
func WriteForeignKeys(dataDir, ifaceName string, data []byte) error {
	if err := validate.InterfaceName(ifaceName); err != nil {
		return err
	}
	return store.AtomicWriteBytes(ForeignKeysPath(dataDir, ifaceName), data, 0600)
}

const (
	managedKeysHeader = "# Public keys wgmanage manages on this interface (generated, do not edit).\n"
	foreignKeysHeader = "# Public keys of hand-configured peers seen in the kernel (generated, do not edit).\n"
)

// keysContent renders a keys file (managed or foreign keys) for the keys in m.
func keysContent(header string, m map[string]bool) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString(header)
	for _, k := range keys {
		b.WriteString("PublicKey = " + k + "\n")
	}
	return b.String()
}

// AddManagedKeys adds keys to the managed-keys file of ifaceName. Import uses
// it to take over kernel peers on purpose: a key in the kernel that is not
// managed is otherwise treated as a hand-configured peer and left alone.
// A running service merges the file at its next reconcile.
func AddManagedKeys(dataDir, ifaceName string, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	lock, err := lockManagedKeys(dataDir, ifaceName)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	m := ReadPeersFileKeys(ManagedKeysPath(dataDir, ifaceName))
	for _, k := range keys {
		m[k] = true
	}
	return WriteManagedKeys(dataDir, ifaceName, []byte(keysContent(managedKeysHeader, m)))
}

// lockManagedKeys takes the lock that every writer of the managed-keys file
// holds: the service (reconcile) and `wgmanage import` (root) may write it at
// the same time.
func lockManagedKeys(dataDir, ifaceName string) (*safefile.Lock, error) {
	if err := validate.InterfaceName(ifaceName); err != nil {
		return nil, err
	}
	lock := safefile.NewLock(ManagedKeysPath(dataDir, ifaceName)+".lock", dataDir)
	if err := lock.Lock(); err != nil {
		return nil, err
	}
	return lock, nil
}

var safePathRe = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)

// AddconfLine returns the PostUp line that loads the peers file.
func AddconfLine(peersPath string) (string, error) {
	if !safePathRe.MatchString(peersPath) || strings.Contains(peersPath, "..") {
		return "", fmt.Errorf("peers file path %q must be absolute and contain only A-Z a-z 0-9 _ . / -", peersPath)
	}
	return "PostUp = wg addconf %i " + peersPath, nil
}

// peerKeepalive returns the server-side keepalive for a peer.
func peerKeepalive(p *model.Peer) int {
	if p.PersistentKeepalive > 0 {
		return p.PersistentKeepalive
	}
	return DefaultKeepalive
}

// peerSecret returns the peer's secret. A missing secret is fine (peer
// imported without keys); any other error is returned, so that a config is
// never written without the PresharedKey just because secrets could not be
// read.
func peerSecret(secrets *store.SecretStore, id string) (*model.Secret, error) {
	sec, err := secrets.Get(id)
	if errors.Is(err, store.ErrSecretNotFound) {
		return &model.Secret{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSecretsUnavailable, err)
	}
	return sec, nil
}

// RenderPeersFile renders the `wg setconf`/`wg addconf` file with every
// active (enabled and not expired) peer.
//
// Peers whose AllowedIPs overlap an earlier peer or a foreign (hand-configured)
// peer are left out: wg addconf would otherwise move the routes to them.
func RenderPeersFile(iface *model.Interface, secrets *store.SecretStore, now time.Time, foreign ...model.Peer) ([]byte, error) {
	conflicts := iface.IPConflicts(now, foreign...)
	var buf bytes.Buffer
	buf.WriteString("# Generated by wgmanage — do not edit, changes are overwritten.\n")
	buf.WriteString("# Format: wg setconf/addconf (no hooks). Loaded by wg-quick with wg addconf.\n")
	for i := range iface.Peers {
		p := &iface.Peers[i]
		if !p.Active(now) {
			continue
		}
		if c, ok := conflicts[p.ID]; ok {
			// Only parsed prefixes go into the comment: names and IDs come
			// from a hand-editable file.
			if c.SameKey {
				buf.WriteString("\n# a peer was left out: its public key belongs to a hand-configured peer\n")
			} else {
				fmt.Fprintf(&buf, "\n# a peer was left out: AllowedIPs %s overlaps %s of another peer\n", c.Prefix, c.OtherPrefix)
			}
			continue
		}
		sec, err := peerSecret(secrets, p.ID)
		if err != nil {
			return nil, fmt.Errorf("peer %s: %w", p.ID, err)
		}
		comment := p.Name
		if validate.PeerName(comment) != nil {
			comment = "peer " + p.ID
		}
		kv := [][2]string{{"PublicKey", p.PublicKey}}
		if sec.PresharedKey != "" {
			kv = append(kv, [2]string{"PresharedKey", sec.PresharedKey})
		}
		kv = append(kv, [2]string{"AllowedIPs", p.AllowedIPs})
		if p.Endpoint != "" {
			if err := validate.Endpoint(p.Endpoint); err != nil {
				return nil, fmt.Errorf("peer %s: %w", p.ID, err)
			}
			kv = append(kv, [2]string{"Endpoint", p.Endpoint})
		}
		kv = append(kv, [2]string{"PersistentKeepalive", strconv.Itoa(peerKeepalive(p))})

		if err := validate.ConfValue("comment", comment); err != nil {
			return nil, fmt.Errorf("peer %s: %w", p.ID, err)
		}
		fmt.Fprintf(&buf, "\n# %s\n[Peer]\n", comment)
		for _, e := range kv {
			v := e[1]
			if e[0] == "Endpoint" {
				v = strings.NewReplacer("[", "", "]", "").Replace(v)
			}
			if err := validate.ConfValue(e[0], v); err != nil {
				return nil, fmt.Errorf("peer %s: %w", p.ID, err)
			}
			fmt.Fprintf(&buf, "%s = %s\n", e[0], e[1])
		}
	}
	return buf.Bytes(), nil
}

// SyncPeersFile writes <dataDir>/<ifaceName>.peers atomically (mode 0600:
// it contains preshared keys).
func SyncPeersFile(dataDir, ifaceName string, iface *model.Interface, secrets *store.SecretStore, foreign ...model.Peer) error {
	if err := validate.InterfaceName(ifaceName); err != nil {
		return err
	}
	data, err := RenderPeersFile(iface, secrets, time.Now(), foreign...)
	if err != nil {
		return err
	}
	return store.AtomicWriteBytes(PeersFilePath(dataDir, ifaceName), data, 0600)
}

// ReadPeersFileKeys returns the public keys listed in a peers file (used to
// know which kernel peers wgmanage manages).
func ReadPeersFileKeys(path string) map[string]bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return map[string]bool{}
	}
	return parseKeys(data)
}

// parseKeys returns the PublicKey values of a peers or keys file.
func parseKeys(data []byte) map[string]bool {
	out := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "publickey") {
			out[strings.TrimSpace(v)] = true
		}
	}
	return out
}

// ── root side: /etc/wireguard/<iface>.conf ─────────────────────────────────

// SetupOptions configures SetupServerConf.
type SetupOptions struct {
	ConfigDir    string // /etc/wireguard
	DataDir      string // /var/lib/wgmanage
	NATInterface string // optional MASQUERADE interface for a NEW config
}

// SetupResult describes what SetupServerConf did.
type SetupResult struct {
	Path          string
	Created       bool   // a new config was written
	Changed       bool   // an existing config was rewritten
	Backup        string // backup of the previous file, if any
	RemovedPeers  int    // wgmanage-managed [Peer] sections moved to the peers file
	ManualPeers   int    // [Peer] sections not known to wgmanage, kept verbatim
	AddconfAdded  bool
	PeersFilePath string
}

var newInterfaceTmpl = template.Must(template.New("iface").Parse(`# Created by "wgmanage interface setup". Owned by root; wgmanage never writes
# this file. Peers managed by wgmanage are loaded from the PostUp file below.
[Interface]
PrivateKey = {{ .ServerPrivateKey }}
Address = {{ .Address }}
ListenPort = {{ .ListenPort }}
{{ .AddconfLine }}
{{ if .NATInterface }}PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o {{ .NATInterface }} -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o {{ .NATInterface }} -j MASQUERADE
{{ end }}`))

// SetupServerConf creates or converts /etc/wireguard/<iface>.conf so that
// it loads the wgmanage peers file. Must run as root (CLI `interface setup`).
//
//   - New file: [Interface] with the server key from peers-secrets.yaml, the
//     addconf PostUp and optional NAT rules (nat_interface comes from the
//     root-owned config.toml, not from the service).
//   - Existing file: [Interface] is kept verbatim and the addconf line is
//     added; [Peer] sections of peers that wgmanage manages are removed (they
//     now come from the peers file); other [Peer] sections (site-to-site
//     peers added by hand) are kept. The previous file is backed up.
func SetupServerConf(o SetupOptions, ifaceName string, iface *model.Interface, secrets *store.SecretStore) (*SetupResult, error) {
	if err := validate.InterfaceName(ifaceName); err != nil {
		return nil, err
	}
	res := &SetupResult{
		Path:          filepath.Join(o.ConfigDir, ifaceName+".conf"),
		PeersFilePath: PeersFilePath(o.DataDir, ifaceName),
	}
	line, err := AddconfLine(res.PeersFilePath)
	if err != nil {
		return nil, err
	}
	// The peers file must exist before wg-quick runs the PostUp.
	if err := SyncPeersFile(o.DataDir, ifaceName, iface, secrets); err != nil {
		return nil, fmt.Errorf("write peers file: %w", err)
	}

	existing, err := os.ReadFile(res.Path)
	switch {
	case os.IsNotExist(err):
		out, err := renderNewInterface(ifaceName, iface, secrets, o.NATInterface, line)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(o.ConfigDir, 0700); err != nil {
			return nil, err
		}
		if err := writeRootFile(res.Path, out); err != nil {
			return nil, err
		}
		res.Created, res.AddconfAdded = true, true
		return res, nil
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", res.Path, err)
	}

	// A config that is not ours (e.g. wg1.conf created by hand before
	// `POST /api/v1/interfaces` generated a new server key — the service
	// cannot see into the root-only /etc/wireguard) would keep its own
	// PrivateKey, while clients get ServerPublicKey: no tunnel would ever
	// come up. Refuse instead of converting it silently.
	if err := checkServerKey(existing, iface.ServerPublicKey); err != nil {
		return nil, fmt.Errorf("%s: %w", res.Path, err)
	}

	managed := map[string]bool{}
	for _, p := range iface.Peers {
		managed[p.PublicKey] = true
	}
	out, st := convertServerConf(existing, line, managed)
	res.RemovedPeers, res.ManualPeers, res.AddconfAdded = st.removed, st.manual, st.addconfAdded
	if bytes.Equal(out, existing) {
		return res, nil
	}
	res.Backup = fmt.Sprintf("%s.bak-%s", res.Path, time.Now().Format("20060102-150405"))
	if err := os.WriteFile(res.Backup, existing, 0600); err != nil {
		return nil, fmt.Errorf("backup %s: %w", res.Path, err)
	}
	if err := writeRootFile(res.Path, out); err != nil {
		return nil, err
	}
	res.Changed = true
	return res, nil
}

// ErrServerKeyMismatch: the [Interface] PrivateKey of an existing wg-quick
// config does not belong to the server key stored by wgmanage.
var ErrServerKeyMismatch = errors.New("server key mismatch")

// checkServerKey compares the [Interface] PrivateKey of conf with the
// expected server public key. Unknown expectations or unparsable keys are
// not an error (wg-quick reports broken keys itself).
func checkServerKey(conf []byte, wantPub string) error {
	if wantPub == "" {
		return nil
	}
	inIface := false
	sc := bufio.NewScanner(bytes.NewReader(conf))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		t := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(t, "[") {
			inIface = strings.EqualFold(t, "[interface]")
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !inIface || !ok || !strings.EqualFold(strings.TrimSpace(k), "privatekey") {
			continue
		}
		priv, err := wgtypes.ParseKey(strings.TrimSpace(v))
		if err != nil {
			return nil
		}
		if got := priv.PublicKey().String(); got != wantPub {
			return fmt.Errorf("%w: PrivateKey in [Interface] has public key %s, wgmanage expects %s; "+
				"take over a running interface with `wgmanage import`, or move the file away so that setup creates a new one",
				ErrServerKeyMismatch, got, wantPub)
		}
		return nil
	}
	return nil
}

func writeRootFile(path string, data []byte) error {
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

type convertStats struct {
	removed, manual int
	addconfAdded    bool
}

// convertServerConf rewrites an existing wg-quick config: keeps [Interface]
// (adding the addconf line if missing), drops managed [Peer] sections
// together with the `# name` comment wgmanage wrote above them, keeps the
// rest verbatim.
func convertServerConf(conf []byte, addconf string, managed map[string]bool) ([]byte, convertStats) {
	var st convertStats
	type section struct {
		lines  []string
		isPeer bool
		pubKey string
	}
	var sections []*section
	cur := &section{}
	sections = append(sections, cur)
	sc := bufio.NewScanner(bytes.NewReader(conf))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			// Comments and blank lines right above a header belong to it.
			var carry []string
			for len(cur.lines) > 0 {
				last := strings.TrimSpace(cur.lines[len(cur.lines)-1])
				if last != "" && !strings.HasPrefix(last, "#") {
					break
				}
				carry = append([]string{cur.lines[len(cur.lines)-1]}, carry...)
				cur.lines = cur.lines[:len(cur.lines)-1]
			}
			cur = &section{lines: append(carry, line), isPeer: strings.EqualFold(t, "[peer]")}
			sections = append(sections, cur)
			continue
		}
		if k, v, ok := strings.Cut(t, "="); ok && cur.isPeer && strings.EqualFold(strings.TrimSpace(k), "publickey") {
			cur.pubKey = strings.TrimSpace(v)
		}
		cur.lines = append(cur.lines, line)
	}

	hasAddconf := false
	for _, s := range sections {
		for _, l := range s.lines {
			if normalizeConfLine(l) == normalizeConfLine(addconf) {
				hasAddconf = true
			}
		}
	}

	var out []string
	for _, s := range sections {
		if s.isPeer {
			if managed[s.pubKey] {
				st.removed++
				continue
			}
			st.manual++
		}
		lines := s.lines
		if !s.isPeer && len(lines) > 0 && strings.EqualFold(strings.TrimSpace(firstHeader(lines)), "[interface]") && !hasAddconf {
			// Insert after the last non-blank, non-comment line of [Interface].
			idx := len(lines)
			for idx > 0 {
				t := strings.TrimSpace(lines[idx-1])
				if t != "" && !strings.HasPrefix(t, "#") {
					break
				}
				idx--
			}
			lines = append(append(append([]string{}, lines[:idx]...), addconf), lines[idx:]...)
			hasAddconf, st.addconfAdded = true, true
		}
		out = append(out, lines...)
	}
	res := strings.Join(out, "\n")
	if !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return []byte(res), st
}

func firstHeader(lines []string) string {
	for _, l := range lines {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "[") {
			return t
		}
	}
	return ""
}

func normalizeConfLine(l string) string {
	k, v, ok := strings.Cut(l, "=")
	if !ok {
		return strings.TrimSpace(l)
	}
	return strings.ToLower(strings.TrimSpace(k)) + "=" + strings.Join(strings.Fields(v), " ")
}

type newInterfaceData struct {
	ServerPrivateKey string
	Address          string
	ListenPort       int
	AddconfLine      string
	NATInterface     string
}

func renderNewInterface(ifaceName string, iface *model.Interface, secrets *store.SecretStore, natIface, addconf string) ([]byte, error) {
	serverSec, err := secrets.Get("server-" + ifaceName)
	if err != nil {
		return nil, fmt.Errorf("get server secret for %s: %w", ifaceName, err)
	}
	addr := iface.Address
	if addr == "" {
		prefix, err := netip.ParsePrefix(iface.Subnet)
		if err != nil {
			return nil, fmt.Errorf("parse subnet: %w", err)
		}
		sip, err := ServerIP(iface.Subnet)
		if err != nil {
			return nil, err
		}
		addr = fmt.Sprintf("%s/%d", sip, prefix.Bits())
	}
	if _, err := netip.ParsePrefix(addr); err != nil {
		return nil, fmt.Errorf("server address %q: %w", addr, err)
	}
	if natIface != "" {
		if err := validate.InterfaceName(natIface); err != nil {
			return nil, fmt.Errorf("nat interface: %w", err)
		}
	}
	if err := validate.ConfValue("server private key", serverSec.PrivateKey); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := newInterfaceTmpl.Execute(&buf, newInterfaceData{
		ServerPrivateKey: serverSec.PrivateKey,
		Address:          addr,
		ListenPort:       iface.ListenPort,
		AddconfLine:      addconf,
		NATInterface:     natIface,
	}); err != nil {
		return nil, fmt.Errorf("render server interface: %w", err)
	}
	return buf.Bytes(), nil
}
