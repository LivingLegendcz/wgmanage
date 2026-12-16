package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/audit"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/notify"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	appTLS "github.com/LivingLegendcz/wgmanage/internal/tls"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

var cfgPath string

func main() {
	root := &cobra.Command{
		Use:          "wgmanage",
		Short:        "WireGuard management tool",
		SilenceUsage: true,
	}
	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", "/etc/wgmanage/config.toml", "Cesta ke konfiguračnímu souboru")
	root.AddCommand(serveCmd(), peerCmd(), tokenCmd(), qrCmd(), sendCmd(), backupCmd(), apikeyCmd(), importCmd(), interfaceCmd(), tlsCmd(), auditCmd())
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

// ── deps ──────────────────────────────────────────────────────────────────

type deps struct {
	cfg     *config.Config
	peers   *store.PeerStore
	secrets *store.SecretStore
	tokens  *store.TokenStore
	mgr     wg.ManagerIface
	recon   *wg.Reconciler
	// activity records last handshakes (data_dir/activity.yaml) for idle detection.
	activity *store.ActivityStore

	auditLog *audit.Log
}

func loadDeps() (*deps, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := os.MkdirAll(cfg.Server.DataDir, 0750); err != nil {
		return nil, err
	}
	// `sudo wgmanage …`: files written as root are handed to the owner of the
	// data directory (see store.AtomicWriteBytes). Also repair files that an
	// older version left owned by root, which the service could not read.
	if fixed, err := store.FixOwnership(cfg.Server.DataDir); err != nil {
		fmt.Fprintf(os.Stderr, "⚠ oprava vlastníka souborů v %s: %v\n", cfg.Server.DataDir, err)
	} else if len(fixed) > 0 {
		fmt.Fprintf(os.Stderr, "ℹ vlastník opraven na vlastníka %s: %s\n", cfg.Server.DataDir, strings.Join(fixed, ", "))
	}
	d := &deps{
		cfg:      cfg,
		peers:    store.NewPeerStore(cfg.Server.DataDir),
		tokens:   store.NewTokenStore(cfg.Server.DataDir),
		activity: store.NewActivityStore(cfg.Server.DataDir),
	}
	d.secrets, err = store.NewSecretStore(cfg.Server.DataDir, cfg.Server.MasterSecret)
	if err != nil {
		return nil, err
	}
	d.auditLog, err = audit.New(cfg.Server.DataDir, cfg.Server.MasterSecret)
	if err != nil {
		return nil, err
	}
	d.mgr, err = wg.NewManager()
	if err != nil {
		// Degraded mode: wgctrl unavailable (no CAP_NET_ADMIN or WG interface down).
		// Server starts in read-only mode — peers visible, WG sync unavailable.
		slog.Warn("wgctrl unavailable, starting in degraded mode (no live WG sync)", "err", err)
		d.mgr = wg.NewDegradedManager(err.Error())
	}
	d.recon = wg.NewReconciler(d.mgr, d.peers, d.secrets, cfg.WG.ConfigDir)
	return d, nil
}

// claimBaseURL returns the public base URL for claim links. Without a
// configured domain/public_ip the public IP is detected (as `serve` does).
func claimBaseURL(cfg *config.Config) string {
	config.ResolvePublicHost(&cfg.Server)
	claimAddr := cfg.Server.ListenHTTPS
	if cfg.Server.ListenPublic != "" {
		claimAddr = cfg.Server.ListenPublic
	}
	return api.PublicBaseURL(cfg.Server.PublicHost(), claimAddr, cfg.Server.Domain != "" || !cfg.Server.InsecureHTTP)
}

// requireActive refuses to issue links for disabled or expired peers.
func requireActive(p *model.Peer) error {
	if !p.Active(time.Now()) {
		return fmt.Errorf("peer %s je vypnutý nebo mu vypršela platnost", p.ID)
	}
	return nil
}

func revokePeerTokens(d *deps, peerID string) {
	if n, err := d.tokens.RevokeForPeer(peerID); err != nil {
		fmt.Fprintf(os.Stderr, "⚠ zneplatnění odkazů: %v\n", err)
	} else if n > 0 {
		fmt.Printf("  Zneplatněno jednorázových odkazů: %d\n", n)
	}
}

// cgnat is the shared address space (RFC 6598), used e.g. by Tailscale.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// adminListenerPublic reports whether the admin listener address is a
// wildcard or a public address, i.e. not limited to the VPN or the host.
func adminListenerPublic(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return true
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		// A host name may resolve to a public address: warn unless it is
		// the loopback name.
		return host != "localhost"
	}
	a = a.Unmap()
	return a.IsUnspecified() || !(a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a))
}

// warnStartup logs configuration that works but is probably not intended.
func warnStartup(cfg *config.Config) {
	if len(cfg.Auth.AllowedAdminCIDRs) == 0 {
		slog.Warn("auth.allowed_admin_cidrs is empty — the admin API is reachable by every client that can reach listen_https (including all VPN peers); only the API key protects it")
	}
	if adminListenerPublic(cfg.Server.ListenHTTPS) {
		slog.Warn("listen_https is not bound to a private (VPN) address — the admin UI and API may be reachable from the internet; bind listen_https to the VPN address and serve claim links with listen_public", "listen_https", cfg.Server.ListenHTTPS)
	}
	if cfg.Server.ListenPublic == "" {
		if host, _, err := net.SplitHostPort(cfg.Server.ListenHTTPS); err == nil {
			if a, err := netip.ParseAddr(host); err == nil && (a.IsPrivate() || a.IsLoopback()) {
				slog.Warn("listen_https is a private address and listen_public is not set — claim links will not be reachable for users without VPN", "listen_https", cfg.Server.ListenHTTPS)
			}
		}
	}
	if cfg.Server.Domain == "" && !cfg.Server.InsecureHTTP {
		slog.Warn("no domain: claim links use a self-signed certificate that end users cannot verify; prefer a domain (Let's Encrypt). Show the fingerprint with: wgmanage tls fingerprint")
	}
	if cfg.Threema.GatewayID != "" && cfg.Threema.PrivateKey == "" {
		slog.Warn("threema.private_key not set — claim links are sent with send_simple and the gateway operator can read them")
	}
}

// findPeerIface returns the interface name that contains peerID.
func findPeerIface(pf *store.PeersFile, peerID string) (string, *model.Interface, *model.Peer) {
	for name, iface := range pf.Interfaces {
		if p := wg.FindPeer(iface, peerID); p != nil {
			return name, iface, p
		}
	}
	return "", nil, nil
}

// ── serve ──────────────────────────────────────────────────────────────────

func serveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Spustit HTTP/HTTPS server",
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			cfg := d.cfg
			setupLogger(cfg)

			// Resolve public host (domain > public_ip > auto-detect).
			config.ResolvePublicHost(&cfg.Server)

			warnStartup(cfg)

			// Formats: legacy plaintext tokens → hashes, secrets → v2 (AAD).
			if ok, err := d.tokens.Migrate(); err != nil {
				return fmt.Errorf("migrate tokens.yaml: %w", err)
			} else if ok {
				slog.Info("migrated legacy plaintext claim tokens to hashes")
			}
			if ok, err := d.secrets.Migrate(); err != nil {
				return fmt.Errorf("migrate peers-secrets.yaml (wrong master_secret?): %w", err)
			} else if ok {
				slog.Info("migrated peers-secrets.yaml to v2 (AES-GCM bound to record ID)")
			}

			// Fix placeholder endpoints in peers.yaml with the real public host.
			if h := cfg.Server.PublicHost(); h != "" {
				fixPlaceholderEndpoints(d.peers, h)
			}

			// Auto-import existing WireGuard peers if peers.yaml is empty.
			// This handles "installed on a server where WG is already running" scenario.
			if autoImportIfEmpty(d.peers, d.secrets, cfg) {
				slog.Info("auto-import complete — rename imported peers via web UI or peer patch")
				slog.Warn("client .conf files in the WireGuard config directory contain private keys in plaintext; delete them after verifying the import", "dir", cfg.WG.ConfigDir)
			}

			slog.Info("startup reconcile")
			if err := d.recon.Reconcile(); err != nil {
				slog.Warn("startup reconcile", "err", err)
			}

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			go wg.WatchPeersFile(ctx, d.peers.Path(), d.recon)
			go wg.StartMonitor(ctx, &wg.Monitor{
				Mgr: d.mgr, Peers: d.peers, Tokens: d.tokens, IsManaged: d.recon.IsManaged,
				OnInterfaceUp: func(iface string) {
					if err := d.recon.Reconcile(); err != nil {
						slog.Warn("reconcile after interface up", "iface", iface, "err", err)
					}
				},
				Activity: d.activity, IdleAfter: cfg.WG.IdleAfter(), IdleDisable: cfg.WG.IdleDisable(),
				OnAutoDisable: func(iface string, p model.Peer, reason string) {
					if err := d.auditLog.Record(audit.Event{
						Actor: "system:monitor", Action: "peer.auto_disable", Iface: iface,
						PeerID: p.ID, PeerName: p.Name, Details: map[string]any{"reason": reason},
					}); err != nil {
						slog.Error("audit auto-disable", "err", err)
					}
				},
			}, cfg.WG.Monitor())
			go func() {
				_ = d.tokens.Purge()
				t := time.NewTicker(6 * time.Hour)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						if err := d.tokens.Purge(); err != nil {
							slog.Warn("token purge", "err", err)
						}
					}
				}
			}()

			useTLS := cfg.Server.Domain != "" || !cfg.Server.InsecureHTTP
			claimAddr := cfg.Server.ListenHTTPS
			if cfg.Server.ListenPublic != "" {
				claimAddr = cfg.Server.ListenPublic
			}
			proxies, err := api.ParseTrustedProxies(cfg.Server.TrustedProxies)
			if err != nil {
				return err
			}
			for _, p := range proxies {
				if api.BroadProxy(p) {
					slog.Warn("server.trusted_proxies contains a broad or public range — every address in it can set the client IP (rate limits, admin allowlist, fail2ban); list only your reverse proxies", "proxy", p.String())
				}
			}
			srv := api.NewServer(api.Options{
				Peers: d.peers, Secrets: d.secrets, Tokens: d.tokens, Mgr: d.mgr, Recon: d.recon,
				Activity: d.activity, IdleAfter: cfg.WG.IdleAfter(),
				Audit:          d.auditLog,
				APIKey:         cfg.Auth.APIKey,
				AdminCIDRs:     cfg.Auth.AllowedAdminCIDRs,
				TrustedProxies: proxies,
				MasterSecret:   cfg.Server.MasterSecret,
				PublicBaseURL:  api.PublicBaseURL(cfg.Server.PublicHost(), claimAddr, useTLS),
				TokenTTL:       cfg.WG.TokenTTL(),
				SMTP:           cfg.SMTP,
				Threema:        cfg.Threema,
			})

			// listen_public=":443" + listen_https="10.10.0.1:443" share one
			// wildcard socket, dispatched by local address.
			listeners := appTLS.PlanListeners(cfg.Server.ListenHTTPS, srv.Handler(), cfg.Server.ListenPublic, srv.PublicHandler())
			selfSigned := []string{cfg.Server.PublicHost()}
			if h, _, err := net.SplitHostPort(cfg.Server.ListenHTTPS); err == nil {
				if a, err := netip.ParseAddr(h); err == nil && !a.IsUnspecified() {
					selfSigned = append(selfSigned, h)
				}
			}
			err = appTLS.Run(ctx, appTLS.Options{
				Domain:          cfg.Server.Domain,
				ACMEEmail:       cfg.Server.ACMEEmail,
				DataDir:         cfg.Server.DataDir,
				ListenHTTP:      cfg.Server.ListenHTTP,
				InsecureHTTP:    cfg.Server.InsecureHTTP,
				SelfSignedHosts: selfSigned,
				Listeners:       listeners,
			})
			slog.Info("wgmanage stopped")
			return err
		},
	}
}

// ── peer ──────────────────────────────────────────────────────────────────

func peerCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "peer", Short: "Správa peerů"}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "Vypsat všechny peery",
		RunE: func(cmd *cobra.Command, args []string) error {
			iface, _ := cmd.Flags().GetString("interface")
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			mgr := d.mgr
			pf, err := d.peers.Load()
			if err != nil {
				return err
			}
			act, err := d.activity.Snapshot()
			if err != nil {
				fmt.Fprintf(os.Stderr, "⚠ activity.yaml: %v\n", err)
			}
			now := time.Now()
			for name, i := range pf.Interfaces {
				if iface != "" && name != iface {
					continue
				}
				conflicts := i.IPConflicts(now)
				stats, _ := mgr.Stats(name)
				statsMap := make(map[string]wg.PeerStats)
				for _, s := range stats {
					statsMap[s.PublicKey] = s
				}
				fmt.Printf("\nInterface: %s  subnet: %s\n", name, i.Subnet)
				fmt.Printf("%-24s %-18s %-12s %s\n", "JMÉNO", "IP", "STATUS", "HANDSHAKE")
				fmt.Println("─────────────────────────────────────────────────────────────────")
				for _, p := range i.Peers {
					status, lastSeen := "vypnuto", "—"
					if p.Enabled {
						if s, ok := statsMap[p.PublicKey]; ok && !s.LastHandshake.IsZero() {
							if time.Since(s.LastHandshake) < api.OnlineThreshold {
								status = "online"
							} else {
								status = "offline"
							}
							lastSeen = s.LastHandshake.Format("02.01 15:04")
						} else {
							status = "offline"
						}
						if t, ok := act.LastSeen[p.ID]; ok && lastSeen == "—" {
							lastSeen = t.Local().Format("02.01 15:04")
						}
						if status != "online" && wg.Idle(p, act, d.cfg.WG.IdleAfter(), now) {
							status = "nečinný"
						}
						if p.Expired(now) {
							status = "expirovaný"
						}
						if _, ok := conflicts[p.ID]; ok {
							status = "konflikt IP"
						}
					}
					fmt.Printf("%-24s %-18s %-12s %s\n", p.Name, p.AllowedIPs, status, lastSeen)
					if c, ok := conflicts[p.ID]; ok {
						fmt.Printf("  ⚠ %s — peer není ve WireGuardu nastavený\n", c.Error())
					}
				}
			}
			return nil
		},
	}
	listCmd.Flags().StringP("interface", "i", "", "Filtrovat podle interface")

	addCmd := &cobra.Command{
		Use:   "add",
		Short: "Přidat nového peera",
		RunE: func(cmd *cobra.Command, args []string) error {
			name, _ := cmd.Flags().GetString("name")
			iface, _ := cmd.Flags().GetString("interface")
			notes, _ := cmd.Flags().GetString("notes")
			if name == "" || iface == "" {
				return fmt.Errorf("--name a --interface jsou povinné")
			}

			if err := validate.PeerName(name); err != nil {
				return err
			}
			routeMode, _ := cmd.Flags().GetString("route-mode")
			routesArg, _ := cmd.Flags().GetString("routes")
			routes, err := cliRoutes(routeMode, routesArg)
			if err != nil {
				return err
			}
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()

			pf, err := d.peers.Load()
			if err != nil {
				return err
			}
			if _, ok := pf.Interfaces[iface]; !ok {
				return fmt.Errorf("interface %s nenalezen v peers.yaml", iface)
			}
			kp, err := wg.GenerateKeyPair()
			if err != nil {
				return err
			}
			keyOrigin := ""
			if pubArg, _ := cmd.Flags().GetString("public-key"); pubArg != "" {
				// The device made its own key pair; the server keeps only the PSK.
				pub, err := wg.ParsePublicKey(pubArg)
				if err != nil {
					return err
				}
				if pf.PublicKeyInUse(pub, "") {
					return store.ErrDuplicatePublicKey
				}
				switch err := d.recon.CheckClientKey(iface, pub); {
				case errors.Is(err, wg.ErrKernelStateUnknown):
					return fmt.Errorf("rozhraní %s neběží a jeho ručně nastavené peery zatím nejsou známé; zkus to, až poběží", iface)
				case err != nil:
					return fmt.Errorf("veřejný klíč patří ručně nastavenému peeru na %s (wg0.conf), wgmanage ho nepřevezme", iface)
				}
				kp.PublicKey, kp.PrivateKey, keyOrigin = pub, "", model.KeyOriginClient
			}
			peer := model.Peer{
				ID:        uuid.New().String(),
				Name:      name,
				PublicKey: kp.PublicKey,
				Enabled:   true,
				CreatedAt: time.Now().UTC(),
				Notes:     notes,
				KeyOrigin: keyOrigin,
				RouteMode: routeMode,
				Routes:    routes,
			}
			if err := d.secrets.Set(peer.ID, &model.Secret{PrivateKey: kp.PrivateKey, PresharedKey: kp.PresharedKey}); err != nil {
				return err
			}
			peer.AllowedIPs, err = d.peers.AddPeerAutoIP(iface, peer)
			if err != nil {
				_ = d.secrets.Delete(peer.ID)
				return err
			}
			// SyncConf first: it records the key as managed before it reaches the kernel.
			if err := d.recon.SyncConf(iface); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ Zápis %s selhal: %v\n", wg.PeersFilePath(d.cfg.Server.DataDir, iface), err)
			}
			// Only a managed key goes to the kernel directly: when SyncConf
			// could not read the kernel, the reconcile that reads it adds the peer.
			if !d.recon.IsManaged(iface, peer.PublicKey) {
				fmt.Fprintf(os.Stderr, "⚠ Peer uložen, ale rozhraní neběží. Do kernelu se přidá při příštím reconcile.\n")
			} else if err := d.mgr.AddPeer(iface, wg.PeerConfigFor(&peer, &model.Secret{PresharedKey: kp.PresharedKey})); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ Peer uložen, ale do kernelu se nepřidal (je wg-quick spuštěn?): %v\n  Projeví se při příštím reconcile.\n", err)
			}
			d.audit("peer.create", iface, peer.ID, peer.Name, map[string]any{"allowed_ips": peer.AllowedIPs, "public_key": peer.PublicKey})
			fmt.Printf("✓ Peer přidán\n  ID:         %s\n  Jméno:      %s\n  IP:         %s\n  Public key: %s\n  Směrování:  %s\n",
				peer.ID, peer.Name, peer.AllowedIPs, peer.PublicKey, pf.Interfaces[iface].EffectiveRouteMode(&peer).Info().Label)
			if keyOrigin == model.KeyOriginClient {
				fmt.Printf("  Privátní klíč zná jen zařízení. Šablonu konfigurace (doplní se do ní vlastní\n  privátní klíč) vypíše: wgmanage peer template --peer %s -i %s\n", peer.ID, iface)
			}
			return nil
		},
	}
	addCmd.Flags().StringP("name", "n", "", "Jméno peera (povinné)")
	addCmd.Flags().StringP("interface", "i", "wg0", "WireGuard interface")
	addCmd.Flags().String("notes", "", "Poznámka")
	addCmd.Flags().String("public-key", "", "Veřejný klíč, který si zařízení vygenerovalo samo (server pak nezná privátní klíč)")
	addRouteFlags(addCmd)

	disableCmd := peerToggleCmd("disable", false)
	enableCmd := peerToggleCmd("enable", true)
	deleteCmd := peerDeleteCmd()
	patchCmd := peerPatchCmd()
	cmd.AddCommand(listCmd, addCmd, disableCmd, enableCmd, deleteCmd, patchCmd, peerTemplateCmd(), routeModesCmd())
	return cmd
}

// addRouteFlags adds --route-mode and --routes to a peer command.
func addRouteFlags(c *cobra.Command) {
	c.Flags().String("route-mode", "", "Co klient posílá do VPN: full, full_nokill, full_lan, split, custom (prázdné = výchozí interface). Vysvětlení: wgmanage peer route-modes")
	c.Flags().String("routes", "", "Sítě (CIDR, oddělené čárkou) navíc pro split/full_lan, nebo celý výčet pro custom")
}

// cliRoutes validates a route mode and routes from the command line.
func cliRoutes(mode, routes string) (string, error) {
	if err := model.ValidateRouteMode(mode); err != nil {
		return "", err
	}
	norm, err := model.NormalizeRoutes(routes)
	if err != nil {
		return "", fmt.Errorf("--routes: %w", err)
	}
	if model.RouteMode(mode) == model.RouteCustom && norm == "" {
		return "", fmt.Errorf("--route-mode custom potřebuje alespoň jednu síť v --routes")
	}
	return norm, nil
}

func routeModesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "route-modes",
		Short: "Vypsat režimy směrování klientského configu a jak se chovají",
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, i := range model.AllRouteModeInfo() {
				def := ""
				if i.Mode == model.DefaultRouteMode {
					def = " (výchozí)"
				}
				fmt.Printf("%s%s: %s\n  %s\n", i.Mode, def, i.Label, i.Summary)
				for _, d := range i.Details {
					fmt.Printf("  • %s\n", d)
				}
				fmt.Println()
			}
			return nil
		},
	}
}

func peerToggleCmd(name string, enable bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:   name,
		Short: map[bool]string{true: "Povolit peera", false: "Zakázat peera"}[enable],
		RunE: func(cmd *cobra.Command, args []string) error {
			peerID, _ := cmd.Flags().GetString("peer")
			iface, _ := cmd.Flags().GetString("interface")
			if peerID == "" || iface == "" {
				return fmt.Errorf("--peer a --interface jsou povinné")
			}
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			pf, err := d.peers.Load()
			if err != nil {
				return err
			}
			ifaceData, ok := pf.Interfaces[iface]
			if !ok {
				return fmt.Errorf("interface %s nenalezen", iface)
			}
			if err := d.peers.UpdatePeer(iface, peerID, func(p *model.Peer) error {
				if enable && p.Expired(time.Now()) {
					return fmt.Errorf("peerovi vypršela platnost (%s) — nejdřív ji změň nebo zruš v UI/API", p.ExpiresAt.Local().Format("02.01.2006 15:04"))
				}
				if enable && !p.Enabled {
					if c := ifaceData.ConflictFor(*p, time.Now()); c != nil {
						return fmt.Errorf("peer nejde povolit: %w", c)
					}
				}
				p.Enabled = enable
				return nil
			}); err != nil {
				return err
			}
			if !enable {
				revokePeerTokens(d, peerID)
			}
			if err := d.recon.Reconcile(); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ reconcile: %v\n", err)
			}
			d.audit("peer."+name, iface, peerID, "", nil)
			fmt.Printf("✓ Peer %s %s\n", peerID, map[bool]string{true: "povolen", false: "zakázán"}[enable])
			return nil
		},
	}
	cmd.Flags().StringP("peer", "p", "", "Peer ID")
	cmd.Flags().StringP("interface", "i", "wg0", "Interface")
	return cmd
}

// peerTemplateCmd prints the config template of a peer that brought its own
// key pair (everything but the private key).
func peerTemplateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "template",
		Short: "Vypsat šablonu konfigurace pro peera s vlastním klíčem (bez privátního klíče)",
		RunE: func(cmd *cobra.Command, args []string) error {
			peerID, _ := cmd.Flags().GetString("peer")
			iface, _ := cmd.Flags().GetString("interface")
			if peerID == "" || iface == "" {
				return fmt.Errorf("--peer a --interface jsou povinné")
			}
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			pf, err := d.peers.Load()
			if err != nil {
				return err
			}
			ifaceData, ok := pf.Interfaces[iface]
			if !ok {
				return fmt.Errorf("interface %s nenalezen", iface)
			}
			conf, peer, err := wg.ClientConfigTemplate(ifaceData, peerID, d.secrets, d.mgr)
			if errors.Is(err, wg.ErrNotClientKey) {
				return fmt.Errorf("šablona je jen pro peery s vlastním klíčem (peer add --public-key); jinak použij qr nebo token create")
			}
			if err != nil {
				return err
			}
			d.audit("peer.config_export", iface, peerID, peer.Name, map[string]any{"via": "template"})
			fmt.Print(conf)
			return nil
		},
	}
	cmd.Flags().StringP("peer", "p", "", "Peer ID")
	cmd.Flags().StringP("interface", "i", "wg0", "Interface")
	return cmd
}

func peerDeleteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "Smazat peera (nevratná operace)",
		RunE: func(cmd *cobra.Command, args []string) error {
			peerID, _ := cmd.Flags().GetString("peer")
			iface, _ := cmd.Flags().GetString("interface")
			if peerID == "" || iface == "" {
				return fmt.Errorf("--peer a --interface jsou povinné")
			}
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			pf, err := d.peers.Load()
			if err != nil {
				return err
			}
			ifaceData, ok := pf.Interfaces[iface]
			if !ok {
				return fmt.Errorf("interface %s nenalezen", iface)
			}
			peer := wg.FindPeer(ifaceData, peerID)
			if peer == nil {
				return fmt.Errorf("peer %s v %s neexistuje", peerID, iface)
			}
			if err := d.peers.DeletePeer(iface, peerID); err != nil {
				return err
			}
			if err := d.secrets.Delete(peerID); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ smazání klíče: %v\n", err)
			}
			revokePeerTokens(d, peerID)
			// Only a managed key: never a hand-configured peer whose key this peer shares.
			if d.recon.IsManaged(iface, peer.PublicKey) {
				if err := d.mgr.RemovePeer(iface, peer.PublicKey); err != nil {
					fmt.Fprintf(os.Stderr, "⚠ odebrání z kernelu: %v\n", err)
				}
			}
			if err := d.recon.SyncConf(iface); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ zápis %s: %v\n", wg.PeersFilePath(d.cfg.Server.DataDir, iface), err)
			}
			d.audit("peer.delete", iface, peerID, peer.Name, nil)
			fmt.Printf("✓ Peer %s smazán\n", peerID)
			return nil
		},
	}
	cmd.Flags().StringP("peer", "p", "", "Peer ID")
	cmd.Flags().StringP("interface", "i", "wg0", "Interface")
	return cmd
}

func peerPatchCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "patch",
		Short: "Upravit jméno, poznámku nebo směrování peera",
		RunE: func(cmd *cobra.Command, args []string) error {
			peerID, _ := cmd.Flags().GetString("peer")
			iface, _ := cmd.Flags().GetString("interface")
			name, _ := cmd.Flags().GetString("name")
			notes, _ := cmd.Flags().GetString("notes")
			if peerID == "" || iface == "" {
				return fmt.Errorf("--peer a --interface jsou povinné")
			}
			if name != "" {
				if err := validate.PeerName(name); err != nil {
					return err
				}
			}
			routeMode, _ := cmd.Flags().GetString("route-mode")
			routesArg, _ := cmd.Flags().GetString("routes")
			if err := model.ValidateRouteMode(routeMode); err != nil {
				return err
			}
			routes, err := model.NormalizeRoutes(routesArg)
			if err != nil {
				return fmt.Errorf("--routes: %w", err)
			}
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			if err := d.peers.UpdatePeer(iface, peerID, func(p *model.Peer) error {
				if name != "" {
					p.Name = name
				}
				if cmd.Flags().Changed("notes") {
					p.Notes = notes
				}
				if cmd.Flags().Changed("route-mode") {
					p.RouteMode = routeMode
				}
				if cmd.Flags().Changed("routes") {
					p.Routes = routes
				}
				if model.RouteMode(p.RouteMode) == model.RouteCustom && p.Routes == "" {
					return fmt.Errorf("--route-mode custom potřebuje alespoň jednu síť v --routes")
				}
				fmt.Printf("✓ Peer %s upraven: name=%q notes=%q route_mode=%q routes=%q\n", peerID, p.Name, p.Notes, p.RouteMode, p.Routes)
				return nil
			}); err != nil {
				return err
			}
			details := map[string]any{}
			if name != "" {
				details["name"] = name
			}
			if cmd.Flags().Changed("notes") {
				details["notes"] = notes
			}
			if cmd.Flags().Changed("route-mode") {
				details["route_mode"] = routeMode
			}
			if cmd.Flags().Changed("routes") {
				details["routes"] = routes
			}
			d.audit("peer.update", iface, peerID, "", details)
			// The peer name appears as a comment in the peers file.
			if err := d.recon.SyncConf(iface); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ zápis %s: %v\n", wg.PeersFilePath(d.cfg.Server.DataDir, iface), err)
			}
			return nil
		},
	}
	cmd.Flags().StringP("peer", "p", "", "Peer ID")
	cmd.Flags().StringP("interface", "i", "wg0", "Interface")
	cmd.Flags().String("name", "", "Nové jméno peera")
	cmd.Flags().String("notes", "", "Nová poznámka")
	addRouteFlags(cmd)
	return cmd
}

// ── token ─────────────────────────────────────────────────────────────────

func tokenCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "token", Short: "Správa tokenů"}
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Vytvořit odkaz ke stažení konfigurace",
		RunE: func(cmd *cobra.Command, args []string) error {
			peerID, _ := cmd.Flags().GetString("peer")
			ttlHours, _ := cmd.Flags().GetInt("ttl")
			if peerID == "" {
				return fmt.Errorf("--peer je povinné")
			}
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			cfg := d.cfg
			pf, err := d.peers.Load()
			if err != nil {
				return err
			}
			name, _, peer := findPeerIface(pf, peerID)
			if name == "" {
				return fmt.Errorf("peer %s neexistuje", peerID)
			}
			if err := requireActive(peer); err != nil {
				return err
			}
			base := claimBaseURL(cfg)
			if base == "" {
				return fmt.Errorf("pro odkaz je potřeba nastavit server.domain nebo server.public_ip")
			}
			ttl := cfg.WG.TokenTTL()
			if cmd.Flags().Changed("ttl") {
				ttl = time.Duration(ttlHours) * time.Hour
			}
			tok, t, err := d.tokens.Issue(peerID, cfg.Server.MasterSecret, ttl)
			if err != nil {
				return err
			}
			d.audit("token.create", "", peerID, "", map[string]any{"id": t.ID, "expires_at": t.ExpiresAt})
			fmt.Printf("✓ %s/claim/%s\n  Platnost: %s\n", base, tok, t.ExpiresAt.Local().Format("02.01.2006 15:04"))
			return nil
		},
	}
	createCmd.Flags().StringP("peer", "p", "", "Peer ID")
	createCmd.Flags().Int("ttl", 24, "Platnost v hodinách (výchozí: wireguard.default_token_ttl)")
	cmd.AddCommand(createCmd)
	return cmd
}

// ── qr ────────────────────────────────────────────────────────────────────

func qrCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "qr",
		Short: "Zobrazit QR kód v terminálu",
		RunE: func(cmd *cobra.Command, args []string) error {
			peerID, _ := cmd.Flags().GetString("peer")
			iface, _ := cmd.Flags().GetString("interface")
			if peerID == "" || iface == "" {
				return fmt.Errorf("--peer a --interface jsou povinné")
			}
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			conf, peerName, err := clientConf(d, iface, peerID)
			if err != nil {
				return err
			}
			d.audit("peer.config_export", iface, peerID, peerName, map[string]any{"via": "qr"})
			return notify.PrintQRTerminal(conf)
		},
	}
	cmd.Flags().StringP("peer", "p", "", "Peer ID")
	cmd.Flags().StringP("interface", "i", "wg0", "Interface")
	return cmd
}

// ── send ──────────────────────────────────────────────────────────────────

func sendCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "send", Short: "Odeslat konfiguraci uživateli"}

	emlCmd := &cobra.Command{
		Use:   "email",
		Short: "Odeslat emailem",
		RunE: func(cmd *cobra.Command, args []string) error {
			peerID, _ := cmd.Flags().GetString("peer")
			iface, _ := cmd.Flags().GetString("interface")
			to, _ := cmd.Flags().GetString("to")
			if peerID == "" || to == "" {
				return fmt.Errorf("--peer a --to jsou povinné")
			}
			addr, err := mail.ParseAddress(to)
			if err != nil {
				return fmt.Errorf("neplatná e-mailová adresa: %w", err)
			}
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			cfg := d.cfg
			if cfg.SMTP.Host == "" {
				return fmt.Errorf("SMTP není nakonfigurováno ([smtp] v config.toml)")
			}
			conf, peerName, err := clientConf(d, iface, peerID)
			if err != nil {
				return err
			}
			base := claimBaseURL(cfg)
			if base == "" {
				return fmt.Errorf("pro odkaz je potřeba nastavit server.domain nebo server.public_ip")
			}
			tok, t, err := d.tokens.Issue(peerID, cfg.Server.MasterSecret, cfg.WG.TokenTTL())
			if err != nil {
				return err
			}
			msg := notify.Message{PeerName: peerName, ClaimURL: base + "/claim/" + tok, ExpiresAt: t.ExpiresAt, Recipient: addr.Address, FileName: wg.ConfFileName(iface, peerName)}
			if cfg.SMTP.AttachConfig {
				png, err := notify.RenderQRPNG(conf)
				if err != nil {
					return err
				}
				msg.Config, msg.QRCodePNG = conf, png
			}
			en := notify.NewEmailNotifier(cfg.SMTP.Host, cfg.SMTP.Port, cfg.SMTP.User, cfg.SMTP.Password, cfg.SMTP.From)
			en.STARTTLS = cfg.SMTP.STARTTLS
			if err := en.Send(context.Background(), msg); err != nil {
				return err
			}
			d.audit("peer.send_email", iface, peerID, peerName, map[string]any{"to": to, "token_id": t.ID})
			fmt.Printf("✓ Email odeslán na %s\n", to)
			return nil
		},
	}
	emlCmd.Flags().StringP("peer", "p", "", "Peer ID")
	emlCmd.Flags().StringP("interface", "i", "wg0", "Interface")
	emlCmd.Flags().String("to", "", "Email příjemce")

	cmd.AddCommand(emlCmd)
	return cmd
}

// clientConf renders the client config of one peer (shared by qr and send).
func clientConf(d *deps, iface, peerID string) (string, string, error) {
	pf, err := d.peers.Load()
	if err != nil {
		return "", "", err
	}
	ifaceData, ok := pf.Interfaces[iface]
	if !ok {
		return "", "", fmt.Errorf("interface %s nenalezen", iface)
	}
	conf, peer, err := wg.ClientConfig(ifaceData, peerID, d.secrets, d.mgr)
	if err != nil {
		return "", "", err
	}
	if err := requireActive(peer); err != nil {
		return "", "", err
	}
	return conf, peer.Name, nil
}

// ── backup ────────────────────────────────────────────────────────────────

func backupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Záloha konfigurace do ZIP",
		RunE: func(cmd *cobra.Command, args []string) error {
			out, _ := cmd.Flags().GetString("out")
			cfg, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			if out == "" {
				out = fmt.Sprintf("wgmanage-backup-%s.zip", time.Now().Format("20060102-150405"))
			}
			if err := store.WriteBackupFile(out, cfg.Server.DataDir); err != nil {
				return err
			}
			fmt.Printf("✓ Záloha: %s (bez tokens.yaml, práva 0600)\n", out)
			return nil
		},
	}
	cmd.Flags().StringP("out", "o", "", "Výstupní soubor")
	return cmd
}

// ── apikey ────────────────────────────────────────────────────────────────

func apikeyCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "apikey", Short: "Generování API klíčů a master secret"}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "generate",
			Short: "Nový API klíč",
			Run: func(cmd *cobra.Command, args []string) {
				key := config.GenerateSecret()
				fmt.Printf("API klíč: %s\n\n[auth]\napi_key = \"%s\"\n", key, key)
			},
		},
		&cobra.Command{
			Use:   "generate-secret",
			Short: "Nový master_secret pro šifrování klíčů",
			Run: func(cmd *cobra.Command, args []string) {
				s := config.GenerateSecret()
				fmt.Printf("Master secret: %s\n\n[server]\nmaster_secret = \"%s\"\n", s, s)
			},
		},
	)
	return cmd
}

// ── helpers ───────────────────────────────────────────────────────────────

func setupLogger(cfg *config.Config) {
	opts := &slog.HandlerOptions{Level: parseLogLevel(cfg.Log.Level), ReplaceAttr: boundLogAttr}
	var h slog.Handler
	if cfg.Log.Format == "json" {
		h = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		h = slog.NewTextHandler(os.Stdout, opts)
	}
	slog.SetDefault(slog.New(h))
}

// logAttrMax bounds every logged value. Values can come from clients (request
// method, path, error texts): no log line may get near journald's LineMax
// (48 KiB), because journald splits a longer line and the continuation would
// start a new journal record with text the client chose.
const logAttrMax = 1024

// boundLogAttr cuts string-like attribute values to logAttrMax bytes.
func boundLogAttr(_ []string, a slog.Attr) slog.Attr {
	switch a.Value.Kind() {
	case slog.KindString, slog.KindAny:
		if s := a.Value.String(); len(s) > logAttrMax {
			cut := logAttrMax
			for cut > 0 && !utf8.RuneStart(s[cut]) {
				cut--
			}
			return slog.String(a.Key, s[:cut]+"…")
		}
	}
	return a
}

func parseLogLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// ── import ─────────────────────────────────────────────────────────────────

func importCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Importovat existující WireGuard peery z běžícího kernelu",
		Long: `Načte aktuální stav WireGuard z kernelu a importuje peery do peers.yaml.

Bezpečné spustit na živém serveru — existující peery jsou přeskočeni, nic se nesmaže.
Server privátní klíč je uložen šifrovaně do peers-secrets.yaml.
Klientské privátní klíče NEJSOU dostupné — importovaní peeři jsou označeni poznámkou.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			endpoint, _ := cmd.Flags().GetString("endpoint")
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()

			results, err := wg.ImportFromKernel(d.peers, d.secrets, d.cfg.WG.ConfigDir, endpoint)
			if err != nil {
				return err
			}
			for _, res := range results {
				fmt.Printf("\nInterface: %s\n", res.Interface)
				fmt.Printf("  Importováno peerů: %d\n", len(res.Imported))
				fmt.Printf("  Přeskočeno (již spravováno): %d\n", res.SkippedPeers)
				for _, p := range res.Imported {
					keyStatus := "⚠ bez privátního klíče"
					if sec, err := d.secrets.Get(p.ID); err == nil && sec.PrivateKey != "" {
						keyStatus = "✓ s privátním klíčem"
					}
					fmt.Printf("  → %-18s %-30s %s\n", p.AllowedIPs, p.Name, keyStatus)
					fmt.Printf("     ID: %s\n", p.ID)
					fmt.Printf("     Přejmenuj: wgmanage peer patch --peer %s --interface %s --name <jmeno>\n", p.ID, res.Interface)
				}
			}
			if len(results) > 0 {
				fmt.Printf("\n⚠ Klientské .conf soubory v %s (a clients/) obsahují privátní klíče v čitelné podobě.\n  Po ověření importu je smaž, klíče jsou teď uložené šifrovaně.\n", d.cfg.WG.ConfigDir)
			}
			if len(results) == 0 {
				fmt.Println("Žádné WireGuard interfacy nenalezeny nebo vše již importováno.")
			}
			return nil
		},
	}
	cmd.Flags().String("endpoint", "", "Veřejná adresa serveru (vpn.example.com nebo vpn.example.com:51820); port se bere z ListenPort každého interfacu, explicitní port platí jen při jediném interfacu")
	return cmd
}

// autoImportIfEmpty imports existing WG peers if peers.yaml has no interfaces yet.
// Called once at serve startup to handle "already running WG" scenario.
func autoImportIfEmpty(peers *store.PeerStore, secrets *store.SecretStore, cfg *config.Config) bool {
	pf, err := peers.Load()
	if err != nil || len(pf.Interfaces) > 0 {
		return false // already has data, don't touch
	}

	slog.Info("peers.yaml is empty — attempting auto-import from running WireGuard")
	// Public host (domain or detected IP) as endpoint hint; the port comes
	// from each interface's ListenPort.
	results, err := wg.ImportFromKernel(peers, secrets, cfg.WG.ConfigDir, cfg.Server.PublicHost())
	if err != nil {
		slog.Warn("auto-import failed (WG not running?)", "err", err)
		return false
	}
	total := 0
	for _, r := range results {
		total += len(r.Imported)
		slog.Info("auto-import", "iface", r.Interface, "peers", len(r.Imported), "skipped", r.SkippedPeers)
	}
	return total > 0 || len(results) > 0
}

// fixPlaceholderEndpoints replaces placeholder WG endpoints (set during import
// when public host was unknown) with the now-resolved public host.
// Loopback addresses (127.0.0.1, localhost) are intentionally NOT treated as
// placeholders — they may be deliberate. Empty endpoint and known placeholder
// strings are replaced in a single atomic save.
func fixPlaceholderEndpoints(peers *store.PeerStore, publicHost string) {
	placeholders := []string{"<your-server-domain>", "<fill-in-your-server-ip>", "<server-ip>"}
	err := peers.SaveBatch(func(pf *store.PeersFile) bool {
		updated := false
		for _, iface := range pf.Interfaces {
			needsFix := iface.Endpoint == ""
			for _, ph := range placeholders {
				if strings.HasPrefix(iface.Endpoint, ph) {
					needsFix = true
					break
				}
			}
			if needsFix {
				port := strconv.Itoa(iface.ListenPort)
				if idx := strings.LastIndex(iface.Endpoint, ":"); idx > 0 {
					port = iface.Endpoint[idx+1:]
				}
				if iface.ListenPort == 0 && port == "" {
					port = "51820"
				}
				iface.Endpoint = net.JoinHostPort(strings.Trim(publicHost, "[]"), port)
				slog.Info("fixed placeholder endpoint", "iface", iface.Name, "endpoint", iface.Endpoint)
				updated = true
			}
		}
		return updated
	})
	if err != nil {
		slog.Warn("fix placeholder endpoints", "err", err)
	}
}

// ── interface setup (root) ─────────────────────────────────────────────────

func interfaceCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "interface", Short: "Správa WireGuard interfaců"}
	setup := &cobra.Command{
		Use:   "setup",
		Short: "Vytvořit nebo převést /etc/wireguard/<iface>.conf (spouští root)",
		Long: `Připraví konfiguraci wg-quick tak, aby načítala peery spravované wgmanage
ze souboru <data_dir>/<iface>.peers (PostUp = wg addconf %i …).

Služba wgmanage pak do /etc/wireguard vůbec nezapisuje: soubor, který root
spouští, vlastní jen root. Spouštěj jako root, po instalaci, upgradu a po
vytvoření nového interfacu přes API.

- Konfigurace neexistuje: vytvoří [Interface] se serverovým klíčem
  a volitelným NAT (wireguard.nat_interface).
- Konfigurace existuje: [Interface] zůstane beze změny, přidá se řádek
  s wg addconf, sekce [Peer] spravované wgmanage se přesunou do peer souboru,
  ručně přidaní peeři (site-to-site) zůstanou. Původní soubor se zálohuje.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			only, _ := cmd.Flags().GetString("interface")
			if os.Geteuid() != 0 {
				return fmt.Errorf("interface setup zapisuje do %s, spusť ho jako root (sudo)", "/etc/wireguard")
			}
			d, err := loadDeps()
			if err != nil {
				return err
			}
			defer d.mgr.Close()
			pf, err := d.peers.Load()
			if err != nil {
				return err
			}
			if only != "" {
				if _, ok := pf.Interfaces[only]; !ok {
					return fmt.Errorf("interface %s nenalezen v peers.yaml", only)
				}
			}
			o := wg.SetupOptions{ConfigDir: d.cfg.WG.ConfigDir, DataDir: d.cfg.Server.DataDir, NATInterface: d.cfg.WG.NATInterface}
			var failed bool
			for name, iface := range pf.Interfaces {
				if only != "" && name != only {
					continue
				}
				res, err := wg.SetupServerConf(o, name, iface, d.secrets)
				if err != nil {
					fmt.Fprintf(os.Stderr, "✗ %s: %v\n", name, err)
					failed = true
					continue
				}
				switch {
				case res.Created:
					fmt.Printf("✓ %s vytvořen\n", res.Path)
				case res.Changed:
					fmt.Printf("✓ %s převeden (záloha: %s)\n", res.Path, res.Backup)
					fmt.Printf("  Peerů přesunuto do %s: %d, ručních [Peer] ponecháno: %d\n", res.PeersFilePath, res.RemovedPeers, res.ManualPeers)
					fmt.Println("  Zkontroluj zbylé PostUp/PostDown v [Interface] — spouští je root.")
				default:
					fmt.Printf("✓ %s už je nastavený\n", res.Path)
				}
			}
			if err := os.Chmod(d.cfg.WG.ConfigDir, 0700); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ chmod %s: %v\n", d.cfg.WG.ConfigDir, err)
			}
			if failed {
				return fmt.Errorf("některé interfacy se nepodařilo nastavit")
			}
			fmt.Println("\nPro načtení změn: systemctl restart wg-quick@<iface> (nebo wg addconf <iface> <peer soubor>)")
			return nil
		},
	}
	setup.Flags().StringP("interface", "i", "", "Jen tento interface (výchozí: všechny z peers.yaml)")
	cmd.AddCommand(setup)
	return cmd
}

// ── tls ───────────────────────────────────────────────────────────────────

func tlsCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "tls", Short: "TLS certifikát"}
	cmd.AddCommand(&cobra.Command{
		Use:   "fingerprint",
		Short: "Vypsat SHA-256 otisk self-signed certifikátu (pro ověření v prohlížeči)",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			fp, err := appTLS.CertFingerprint(filepath.Join(cfg.Server.DataDir, "certs"))
			if err != nil {
				return fmt.Errorf("self-signed certifikát nenalezen (vytvoří ho až běžící server bez domény): %w", err)
			}
			fmt.Printf("SHA-256: %s\n", fp)
			return nil
		},
	})
	return cmd
}
