package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"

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
		RunE: func(cmd *cobra.Command, args []string) error {
			file, _ := cmd.Flags().GetString("file")
			cfg, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			if file == "" {
				file = filepath.Join(cfg.Server.DataDir, audit.FileName)
			}
			f, err := os.Open(file)
			if err != nil {
				return err
			}
			defer f.Close()
			res := audit.Verify(f, audit.DeriveKey(cfg.Server.MasterSecret))
			if !res.OK {
				return fmt.Errorf("✗ audit log je porušen na řádku %d (záznam #%d): %s", res.BadLine, res.BadSeq, res.Error)
			}
			fmt.Printf("✓ %s: %d záznamů, řetězec neporušen\n", file, res.Entries)
			return nil
		},
	}
	verify.Flags().String("file", "", "Soubor k ověření (výchozí: <data_dir>/audit.jsonl), např. ze zálohy")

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
