package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/audit"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/notify"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	appTLS "github.com/LivingLegendcz/wgmanage/internal/tls"
	"github.com/LivingLegendcz/wgmanage/internal/validate"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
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
	root.AddCommand(serveCmd(), peerCmd(), tokenCmd(), qrCmd(), sendCmd(), backupCmd(), apikeyCmd(), importCmd(), auditCmd())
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
	d := &deps{
		cfg:    cfg,
		peers:  store.NewPeerStore(cfg.Server.DataDir),
		tokens: store.NewTokenStore(cfg.Server.DataDir),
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
	d.recon.NATInterface = cfg.WG.NATInterface
	return d, nil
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

			// Fix placeholder endpoints in peers.yaml with the real public host.
			if h := cfg.Server.PublicHost(); h != "" {
				fixPlaceholderEndpoints(d.peers, h)
			}

			// Auto-import existing WireGuard peers if peers.yaml is empty.
			// This handles "installed on a server where WG is already running" scenario.
			if autoImportIfEmpty(d.peers, d.secrets, cfg) {
				slog.Info("auto-import complete — rename imported peers via web UI or peer patch")
			}

			slog.Info("startup reconcile")
			if err := d.recon.Reconcile(); err != nil {
				slog.Warn("startup reconcile", "err", err)
			}

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			go wg.WatchPeersFile(ctx, d.peers.Path(), d.recon)
			go wg.StartMonitor(ctx, d.mgr, d.peers, cfg.WG.Monitor())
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
			srv := api.NewServer(api.Options{
				Peers: d.peers, Secrets: d.secrets, Tokens: d.tokens, Mgr: d.mgr, Recon: d.recon,
				Audit:         d.auditLog,
				APIKey:        cfg.Auth.APIKey,
				AdminCIDRs:    cfg.Auth.AllowedAdminCIDRs,
				MasterSecret:  cfg.Server.MasterSecret,
				PublicBaseURL: api.PublicBaseURL(cfg.Server.PublicHost(), claimAddr, useTLS),
				TokenTTL:      cfg.WG.TokenTTL(),
				SMTP:          cfg.SMTP,
				Threema:       cfg.Threema,
			})

			listeners := []appTLS.Listener{{Addr: cfg.Server.ListenHTTPS, Handler: srv.Handler()}}
			if cfg.Server.ListenPublic != "" && cfg.Server.ListenPublic != cfg.Server.ListenHTTPS {
				listeners = append(listeners, appTLS.Listener{Addr: cfg.Server.ListenPublic, Handler: srv.PublicHandler()})
			}
			err = appTLS.Run(ctx, appTLS.Options{
				Domain:          cfg.Server.Domain,
				ACMEEmail:       cfg.Server.ACMEEmail,
				DataDir:         cfg.Server.DataDir,
				ListenHTTP:      cfg.Server.ListenHTTP,
				InsecureHTTP:    cfg.Server.InsecureHTTP,
				SelfSignedHosts: []string{cfg.Server.PublicHost()},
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
			for name, i := range pf.Interfaces {
				if iface != "" && name != iface {
					continue
				}
				stats, _ := mgr.Stats(name)
				statsMap := make(map[string]wg.PeerStats)
				for _, s := range stats {
					statsMap[s.PublicKey] = s
				}
				fmt.Printf("\nInterface: %s  subnet: %s\n", name, i.Subnet)
				fmt.Printf("%-24s %-18s %-10s %s\n", "JMÉNO", "IP", "STATUS", "HANDSHAKE")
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
					}
					fmt.Printf("%-24s %-18s %-10s %s\n", p.Name, p.AllowedIPs, status, lastSeen)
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
			peer := model.Peer{
				ID:        uuid.New().String(),
				Name:      name,
				PublicKey: kp.PublicKey,
				Enabled:   true,
				CreatedAt: time.Now().UTC(),
				Notes:     notes,
			}
			if err := d.secrets.Set(peer.ID, &model.Secret{PrivateKey: kp.PrivateKey, PresharedKey: kp.PresharedKey}); err != nil {
				return err
			}
			peer.AllowedIPs, err = d.peers.AddPeerAutoIP(iface, peer)
			if err != nil {
				_ = d.secrets.Delete(peer.ID)
				return err
			}
			if err := d.mgr.AddPeer(iface, wg.PeerConfig{
				PublicKey:    kp.PublicKey,
				PresharedKey: kp.PresharedKey,
				AllowedIP:    peer.AllowedIPs,
			}); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ Peer uložen, ale do kernelu se nepřidal (je wg-quick spuštěn?): %v\n  Projeví se při příštím reconcile.\n", err)
			}
			if err := d.recon.SyncConf(iface); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ Zápis %s.conf selhal: %v\n", iface, err)
			}
			d.audit("peer.create", iface, peer.ID, peer.Name, map[string]any{"allowed_ips": peer.AllowedIPs, "public_key": peer.PublicKey})
			fmt.Printf("✓ Peer přidán\n  ID:         %s\n  Jméno:      %s\n  IP:         %s\n  Public key: %s\n",
				peer.ID, peer.Name, peer.AllowedIPs, peer.PublicKey)
			return nil
		},
	}
	addCmd.Flags().StringP("name", "n", "", "Jméno peera (povinné)")
	addCmd.Flags().StringP("interface", "i", "wg0", "WireGuard interface")
	addCmd.Flags().String("notes", "", "Poznámka")

	disableCmd := peerToggleCmd("disable", false)
	enableCmd := peerToggleCmd("enable", true)
	deleteCmd := peerDeleteCmd()
	patchCmd := peerPatchCmd()
	cmd.AddCommand(listCmd, addCmd, disableCmd, enableCmd, deleteCmd, patchCmd)
	return cmd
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
			if err := d.peers.UpdatePeer(iface, peerID, func(p *model.Peer) error {
				p.Enabled = enable
				return nil
			}); err != nil {
				return err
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
			if err := d.mgr.RemovePeer(iface, peer.PublicKey); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ odebrání z kernelu: %v\n", err)
			}
			if err := d.recon.SyncConf(iface); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ zápis %s.conf: %v\n", iface, err)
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
		Short: "Upravit jméno nebo poznámku peera",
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
				fmt.Printf("✓ Peer %s upraven: name=%q notes=%q\n", peerID, p.Name, p.Notes)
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
			d.audit("peer.update", iface, peerID, "", details)
			// The peer name appears as a comment in the server config.
			if err := d.recon.SyncConf(iface); err != nil {
				fmt.Fprintf(os.Stderr, "⚠ zápis %s.conf: %v\n", iface, err)
			}
			return nil
		},
	}
	cmd.Flags().StringP("peer", "p", "", "Peer ID")
	cmd.Flags().StringP("interface", "i", "wg0", "Interface")
	cmd.Flags().String("name", "", "Nové jméno peera")
	cmd.Flags().String("notes", "", "Nová poznámka")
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
			if name, _, _ := findPeerIface(pf, peerID); name == "" {
				return fmt.Errorf("peer %s neexistuje", peerID)
			}
			claimAddr := cfg.Server.ListenHTTPS
			if cfg.Server.ListenPublic != "" {
				claimAddr = cfg.Server.ListenPublic
			}
			base := api.PublicBaseURL(cfg.Server.PublicHost(), claimAddr, cfg.Server.Domain != "" || !cfg.Server.InsecureHTTP)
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
			claimAddr := cfg.Server.ListenHTTPS
			if cfg.Server.ListenPublic != "" {
				claimAddr = cfg.Server.ListenPublic
			}
			base := api.PublicBaseURL(cfg.Server.PublicHost(), claimAddr, cfg.Server.Domain != "" || !cfg.Server.InsecureHTTP)
			if base == "" {
				return fmt.Errorf("pro odkaz je potřeba nastavit server.domain nebo server.public_ip")
			}
			tok, t, err := d.tokens.Issue(peerID, cfg.Server.MasterSecret, cfg.WG.TokenTTL())
			if err != nil {
				return err
			}
			msg := notify.Message{PeerName: peerName, ClaimURL: base + "/claim/" + tok, ExpiresAt: t.ExpiresAt, Recipient: to}
			if cfg.SMTP.AttachConfig {
				png, err := notify.RenderQRPNG(conf)
				if err != nil {
					return err
				}
				msg.Config, msg.QRCodePNG = conf, png
			}
			en := notify.NewEmailNotifier(cfg.SMTP.Host, cfg.SMTP.Port, cfg.SMTP.User, cfg.SMTP.Password, cfg.SMTP.From)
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
	opts := &slog.HandlerOptions{Level: parseLogLevel(cfg.Log.Level)}
	var h slog.Handler
	if cfg.Log.Format == "json" {
		h = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		h = slog.NewTextHandler(os.Stdout, opts)
	}
	slog.SetDefault(slog.New(h))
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
					if p.Notes != wg.ImportedWithoutKeyNote {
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
	cmd.Flags().String("endpoint", "", "Veřejný endpoint serveru (např. vpn.example.com:51820)")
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
	// Use public host (domain or detected IP) as WG endpoint hint
	endpoint := ""
	if h := cfg.Server.PublicHost(); h != "" {
		endpoint = h + ":51820"
	}
	results, err := wg.ImportFromKernel(peers, secrets, cfg.WG.ConfigDir, endpoint)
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
				port := "51820"
				if idx := strings.LastIndex(iface.Endpoint, ":"); idx > 0 {
					port = iface.Endpoint[idx+1:]
				}
				iface.Endpoint = publicHost + ":" + port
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
