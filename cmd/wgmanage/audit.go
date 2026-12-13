package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"

	"github.com/LivingLegendcz/wgmanage/internal/audit"
	"github.com/LivingLegendcz/wgmanage/internal/config"
	"github.com/spf13/cobra"
)

// cliActor identifies the operator of a CLI command in the audit log.
func cliActor() string {
	name := "unknown"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	if su := os.Getenv("SUDO_USER"); su != "" && su != name {
		name = su + " (sudo " + name + ")"
	}
	return "cli:" + name
}

// audit records a CLI change. Failures are reported but never abort the
// command: the change itself has already happened.
func (d *deps) audit(action, iface, peerID, peerName string, details map[string]any) {
	if err := d.auditLog.Record(audit.Event{
		Actor:    cliActor(),
		Action:   action,
		Iface:    iface,
		PeerID:   peerID,
		PeerName: peerName,
		Details:  details,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "⚠ zápis do audit logu selhal: %v\n", err)
	}
}

func auditCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "audit", Short: "Audit log (kdo co kdy změnil)"}

	open := func() (*audit.Log, error) {
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return nil, err
		}
		return audit.New(cfg.Server.DataDir, cfg.Server.MasterSecret)
	}

	verify := &cobra.Command{
		Use:   "verify",
		Short: "Ověřit neporušenost hash řetězce",
		Long: `Ověří hash řetězec audit logu včetně odrotovaných souborů (audit.jsonl.1 …).

Odstranění posledních záznamů řetězec neporuší. Každý záznam ale jde i do
journalu (zpráva "audit" se seq a hash), mimo datový adresář. Porovnej s ním:

  journalctl -u wgmanage -g '^audit' -o cat | tail -n 1
  wgmanage audit verify --expect-seq <seq> --expect-hash <hash>`,
		RunE: func(cmd *cobra.Command, args []string) error {
			file, _ := cmd.Flags().GetString("file")
			expSeq, _ := cmd.Flags().GetUint64("expect-seq")
			expHash, _ := cmd.Flags().GetString("expect-hash")
			if expHash != "" && expSeq == 0 {
				return fmt.Errorf("--expect-hash potřebuje --expect-seq")
			}
			cfg, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			opts := audit.VerifyOptions{ExpectSeq: expSeq, ExpectHash: expHash}
			var res audit.VerifyResult
			if file != "" {
				// A single file, e.g. from a backup: older entries may have
				// been rotated into other files.
				opts.AllowAnchor = true
				res = audit.VerifyFiles([]string{file}, audit.DeriveKey(cfg.Server.MasterSecret), opts)
			} else {
				l, err := audit.New(cfg.Server.DataDir, cfg.Server.MasterSecret)
				if err != nil {
					return err
				}
				file = l.Path()
				res = l.VerifyWith(opts)
			}
			if !res.OK {
				where := file
				if res.File != "" {
					where = res.File
				}
				return fmt.Errorf("✗ audit log %s je porušen na řádku %d (záznam #%d): %s", where, res.BadLine, res.BadSeq, res.Error)
			}
			if res.Entries == 0 {
				fmt.Printf("✓ %s: žádné záznamy\n", file)
				return nil
			}
			fmt.Printf("✓ %s: %d záznamů (#%d–#%d), řetězec neporušen\n", file, res.Entries, res.FirstSeq, res.LastSeq)
			if res.FirstSeq > 1 {
				fmt.Printf("  Záznamy před #%d byly odrotovány.\n", res.FirstSeq)
			}
			fmt.Printf("  Poslední záznam: #%d hash %s\n", res.LastSeq, res.LastHash)
			if expSeq == 0 {
				fmt.Println("  Useknutý konec odhalí jen porovnání s journalem: --expect-seq a --expect-hash (viz --help).")
			}
			return nil
		},
	}
	verify.Flags().String("file", "", "Soubor k ověření místo <data_dir>/audit.jsonl*, např. ze zálohy")
	verify.Flags().Uint64("expect-seq", 0, "Číslo záznamu, které log musí obsahovat (poslední seq z journalu)")
	verify.Flags().String("expect-hash", "", "Hash záznamu --expect-seq (z journalu)")

	tail := &cobra.Command{
		Use:   "tail",
		Short: "Vypsat poslední záznamy",
		RunE: func(cmd *cobra.Command, args []string) error {
			n, _ := cmd.Flags().GetInt("lines")
			asJSON, _ := cmd.Flags().GetBool("json")
			l, err := open()
			if err != nil {
				return err
			}
			entries, err := l.Tail(n)
			if err != nil {
				return err
			}
			for i := len(entries) - 1; i >= 0; i-- {
				e := entries[i]
				if asJSON {
					b, _ := json.Marshal(e)
					fmt.Println(string(b))
					continue
				}
				target := e.Iface
				if e.PeerName != "" || e.PeerID != "" {
					p := e.PeerName
					if p == "" {
						p = e.PeerID
					}
					target += "/" + p
				}
				fmt.Printf("#%-5d %s  %-28s %-7s %-22s %-24s %s\n", e.Seq, e.Time.Local().Format("2006-01-02 15:04:05"),
					e.Actor, e.Outcome, e.Action, target, string(e.Details))
			}
			return nil
		},
	}
	tail.Flags().IntP("lines", "n", 50, "Počet záznamů")
	tail.Flags().Bool("json", false, "Výstup jako JSON lines")

	cmd.AddCommand(verify, tail)
	return cmd
}
