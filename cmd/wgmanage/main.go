package main

import (
	"archive/zip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"path/filepath"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/notify"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	appTLS "github.com/LivingLegendcz/wgmanage/internal/tls"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
	"github.com/spf13/cobra"
)

var cfgPath string

func main() {
	root := &cobra.Command{
		Use:   "wgmanage",
		Short: "WireGuard management tool",
	}
	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", "/etc/wgmanage/config.toml", "Cesta ke konfiguračnímu souboru")
	root.AddCommand(serveCmd(), peerCmd(), tokenCmd(), qrCmd(), sendCmd(), backupCmd(), apikeyCmd(), importCmd())
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

// ── deps ──────────────────────────────────────────────────────────────────

func loadDeps() (*config.Config, *store.PeerStore, *store.SecretStore, *store.TokenStore, wg.ManagerIface, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("config: %w", err)
	}
	if err := os.MkdirAll(cfg.Server.DataDir, 0755); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	peers := store.NewPeerStore(cfg.Server.DataDir)
	secrets, err := store.NewSecretStore(cfg.Server.DataDir, cfg.Server.MasterSecret)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	tokens := store.NewTokenStore(cfg.Server.DataDir)
	mgr, err := wg.NewManager()
	if err != nil {
		// Degraded mode: wgctrl unavailable (no CAP_NET_ADMIN or WG interface down).
		// Server starts in read-only mode — peers visible, WG sync unavailable.
		slog.Warn("wgctrl unavailable, starting in degraded mode (no live WG sync)", "err", err)
		return cfg, peers, secrets, tokens, wg.NewDegradedManager(err.Error()), nil
	}
	return cfg, peers, secrets, tokens, mgr, nil
}

// ── serve ──────────────────────────────────────────────────────────────────

func serveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Spustit HTTP/HTTPS server",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, peers, secrets, tokens, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()
			setupLogger(cfg)

			// Resolve public host (domain > public_ip > auto-detect).
			config.ResolvePublicHost(&cfg.Server)

			// Fix placeholder endpoints in peers.yaml with the real public host.
			if h := cfg.Server.PublicHost(); h != "" {
				fixPlaceholderEndpoints(peers, h)
			}

			// Auto-import existing WireGuard peers if peers.yaml is empty.
			// This handles "installed on a server where WG is already running" scenario.
			if autoImportIfEmpty(peers, secrets, cfg) {
				slog.Info("auto-import complete — rename imported peers via web UI or peer patch")
			}

			recon := wg.NewReconciler(mgr, peers, secrets, cfg.WG.ConfigDir)
			slog.Info("startup reconcile")
			if err := recon.Reconcile(); err != nil {
				slog.Warn("startup reconcile", "err", err)
			}

			monInterval, _ := time.ParseDuration(cfg.WG.MonitorInterval)
			if monInterval == 0 {
				monInterval = 30 * time.Second
			}

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			go wg.WatchPeersFile(ctx, peers.Path(), recon)
			go wg.StartMonitor(ctx, mgr, peers, monInterval)
			go func() {
				_ = tokens.Purge()
				for {
					select {
					case <-ctx.Done():
						return
					case <-time.After(6 * time.Hour):
						if err := tokens.Purge(); err != nil {
							slog.Warn("token purge", "err", err)
						}
					}
				}
			}()

			srv := api.NewServer(peers, secrets, tokens, mgr, recon,
				cfg.Auth.APIKey, cfg.Auth.AllowedAdminCIDRs,
				cfg.WG.ConfigDir, cfg.Server.PublicHost(), cfg.Server.MasterSecret,
				cfg.SMTP, cfg.Threema)
			handler := srv.Handler()

			if cfg.Server.Domain != "" {
				slog.Info("HTTPS", "domain", cfg.Server.Domain, "listen", cfg.Server.ListenHTTPS)
				return appTLS.ServeTLS(cfg.Server.Domain, cfg.Server.ListenHTTP, cfg.Server.ListenHTTPS, cfg.Server.DataDir, cfg.Server.ACMEEmail, handler)
			}
			slog.Info("HTTP (no domain)", "listen", cfg.Server.ListenHTTPS)
			return appTLS.ServeHTTP(cfg.Server.ListenHTTPS, handler)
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
			_, peers, _, _, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()
			pf, err := peers.Load()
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
							if time.Since(s.LastHandshake) < 3*time.Minute {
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

			cfg, peers, secrets, _, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()

			pf, err := peers.Load()
			if err != nil {
				return err
			}
			ifaceData, ok := pf.Interfaces[iface]
			if !ok {
				return fmt.Errorf("interface %s nenalezen v peers.yaml", iface)
			}

			var usedIPs []string
			for _, p := range ifaceData.Peers {
				ip := p.AllowedIPs
				if len(ip) > 3 && ip[len(ip)-3:] == "/32" {
					ip = ip[:len(ip)-3]
				}
				usedIPs = append(usedIPs, ip)
			}
			nextIP, err := wg.NextFreeIP(ifaceData.Subnet, usedIPs)
			if err != nil {
				return err
			}
			kp, err := wg.GenerateKeyPair()
			if err != nil {
				return err
			}
			peer := model.Peer{
				ID:         uuid.New().String(),
				Name:       name,
				PublicKey:  kp.PublicKey,
				AllowedIPs: nextIP,
				Enabled:    true,
				CreatedAt:  time.Now().UTC(),
				Notes:      notes,
			}
			if err := secrets.Set(peer.ID, &model.Secret{PrivateKey: kp.PrivateKey, PresharedKey: kp.PresharedKey}); err != nil {
				return err
			}
			if err := peers.AddPeer(iface, ifaceData, peer); err != nil {
				return err
			}
			if err := mgr.AddPeer(iface, wg.PeerConfig{
				PublicKey:    kp.PublicKey,
				PresharedKey: kp.PresharedKey,
				AllowedIP:    nextIP,
			}); err != nil {
				return fmt.Errorf("wgctrl (je wg-quick spuštěn?): %w", err)
			}
			pf2, _ := peers.Load()
			if pf2 != nil {
				if i2, ok := pf2.Interfaces[iface]; ok {
					_ = wg.SyncServerConf(cfg.WG.ConfigDir, iface, i2, secrets)
				}
			}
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
			cfg, peers, secrets, _, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()
			if err := peers.UpdatePeer(iface, peerID, func(p *model.Peer) error {
				p.Enabled = enable
				return nil
			}); err != nil {
				return err
			}
			recon := wg.NewReconciler(mgr, peers, secrets, cfg.WG.ConfigDir)
			_ = recon.Reconcile()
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
			_, peers, secrets, _, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()
			pf, _ := peers.Load()
			var pubKey string
			if pf != nil {
				if i, ok := pf.Interfaces[iface]; ok {
					for _, p := range i.Peers {
						if p.ID == peerID {
							pubKey = p.PublicKey
							break
						}
					}
				}
			}
			_ = peers.DeletePeer(iface, peerID)
			_ = secrets.Delete(peerID)
			if pubKey != "" {
				_ = mgr.RemovePeer(iface, pubKey)
			}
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
			_, peers, _, _, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()
			return peers.UpdatePeer(iface, peerID, func(p *model.Peer) error {
				if name != "" {
					p.Name = name
				}
				if cmd.Flags().Changed("notes") {
					p.Notes = notes
				}
				fmt.Printf("✓ Peer %s upraven: name=%q notes=%q\n", peerID, p.Name, p.Notes)
				return nil
			})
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
			ttl, _ := cmd.Flags().GetInt("ttl")
			if peerID == "" {
				return fmt.Errorf("--peer je povinné")
			}
			cfg, _, _, tokens, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()
			tok, err := makeHMACToken(peerID, cfg.Server.MasterSecret)
			if err != nil {
				return err
			}
			t := model.Token{
				ID:        tok[:8],
				PeerID:    peerID,
				Token:     tok,
				ExpiresAt: time.Now().Add(time.Duration(ttl) * time.Hour),
			}
			if err := tokens.Add(t); err != nil {
				return err
			}
			fmt.Printf("✓ https://%s/claim/%s\n  Platnost: %s\n", cfg.Server.Domain, tok, t.ExpiresAt.Format("02.01.2006 15:04"))
			return nil
		},
	}
	createCmd.Flags().StringP("peer", "p", "", "Peer ID")
	createCmd.Flags().Int("ttl", 24, "Platnost v hodinách")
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
			_, peers, secrets, _, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()
			pf, err := peers.Load()
			if err != nil {
				return err
			}
			ifaceData, ok := pf.Interfaces[iface]
			if !ok {
				return fmt.Errorf("interface %s nenalezen", iface)
			}
			var peer *model.Peer
			for i := range ifaceData.Peers {
				if ifaceData.Peers[i].ID == peerID {
					peer = &ifaceData.Peers[i]
					break
				}
			}
			if peer == nil {
				return fmt.Errorf("peer %s nenalezen", peerID)
			}
			sec, err := secrets.Get(peerID)
			if err != nil {
				return err
			}
			serverPubKey, err := mgr.DevicePublicKey(iface)
			if err != nil {
				return err
			}
			conf, err := wg.RenderClientConf(ifaceData, peer, sec, serverPubKey)
			if err != nil {
				return err
			}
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
			cfg, peers, secrets, _, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()
			conf, peerName, qrPNG, err := buildConfAndQR(peers, secrets, mgr, iface, peerID)
			if err != nil {
				return err
			}
			en := notify.NewEmailNotifier(cfg.SMTP.Host, cfg.SMTP.Port, cfg.SMTP.User, cfg.SMTP.Password, cfg.SMTP.From, cfg.SMTP.STARTTLS)
			if err := en.Send(context.Background(), notify.Message{
				PeerName: peerName, Config: conf, QRCodePNG: qrPNG, Recipient: to,
			}); err != nil {
				return err
			}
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

func buildConfAndQR(peers *store.PeerStore, secrets *store.SecretStore, mgr wg.ManagerIface, iface, peerID string) (string, string, []byte, error) {
	pf, err := peers.Load()
	if err != nil {
		return "", "", nil, err
	}
	ifaceData, ok := pf.Interfaces[iface]
	if !ok {
		return "", "", nil, fmt.Errorf("interface %s nenalezen", iface)
	}
	var peer *model.Peer
	for i := range ifaceData.Peers {
		if ifaceData.Peers[i].ID == peerID {
			peer = &ifaceData.Peers[i]
			break
		}
	}
	if peer == nil {
		return "", "", nil, fmt.Errorf("peer %s nenalezen", peerID)
	}
	sec, err := secrets.Get(peerID)
	if err != nil {
		return "", "", nil, err
	}
	serverPubKey, err := mgr.DevicePublicKey(iface)
	if err != nil {
		return "", "", nil, err
	}
	conf, err := wg.RenderClientConf(ifaceData, peer, sec, serverPubKey)
	if err != nil {
		return "", "", nil, err
	}
	qrPNG, err := notify.RenderQRPNG(conf)
	if err != nil {
		return "", "", nil, err
	}
	return conf, peer.Name, qrPNG, nil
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
			return zipBackup(cfg.Server.DataDir, out)
		},
	}
	cmd.Flags().StringP("out", "o", "", "Výstupní soubor")
	return cmd
}

func zipBackup(dataDir, out string) error {
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	defer zw.Close()
	for _, name := range []string{"peers.yaml", "peers-secrets.yaml", "tokens.yaml"} {
		data, err := os.ReadFile(filepath.Join(dataDir, name))
		if err != nil {
			continue
		}
		fw, err := zw.Create(name)
		if err != nil {
			return err
		}
		fw.Write(data)
	}
	fmt.Printf("✓ Záloha: %s\n", out)
	return nil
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
			cfg, peers, secrets, _, mgr, err := loadDeps()
			if err != nil {
				return err
			}
			defer mgr.Close()

			results, err := wg.ImportFromKernel(peers, secrets, cfg.WG.ConfigDir, endpoint)
			if err != nil {
				return err
			}
			for _, res := range results {
				fmt.Printf("\nInterface: %s\n", res.Interface)
				fmt.Printf("  Importováno peerů: %d\n", len(res.Imported))
				fmt.Printf("  Přeskočeno (již spravováno): %d\n", res.SkippedPeers)
				for _, p := range res.Imported {
					keyStatus := "⚠ bez privátního klíče"
					if !strings.HasPrefix(p.Notes, "Importováno z běžícího") {
						keyStatus = "✓ s privátním klíčem"
					}
					fmt.Printf("  → %-18s %-30s %s\n", p.AllowedIPs, p.Name, keyStatus)
					fmt.Printf("     ID: %s\n", p.ID)
					fmt.Printf("     Přejmenuj: wgmanage peer patch --peer %s --interface wg0 --name <jmeno>\n", p.ID)
				}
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
	peers.SaveBatch(func(pf *store.PeersFile) bool {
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
}

func makeHMACToken(peerID, masterSecret string) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("rand: %w", err)
	}
	mac := hmac.New(sha256.New, []byte(masterSecret))
	mac.Write(nonce)
	mac.Write([]byte(peerID))
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(append(nonce, sig...)), nil
}
