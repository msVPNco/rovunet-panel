package binary

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestForwardRepairPreservesPriorRecoveryAndCurrentLedger(t *testing.T) {
	for _, restored := range []bool{false, true} {
		t.Run(map[bool]string{false: "installed", true: "previous-restored"}[restored], func(t *testing.T) {
			d := t.TempDir()
			target := filepath.Join(d, "rovunet")
			candidate := filepath.Join(d, "candidate")
			recovery := t.TempDir()
			if err := os.Chmod(recovery, 0700); err != nil {
				t.Fatal(err)
			}
			old := []byte("old executable")
			next := []byte("authenticated staged executable")
			os.WriteFile(target, old, 0755)
			os.WriteFile(candidate, next, 0755)
			tx, e := BeginUpdate(target, candidate, "old-snapshot", "2.0.1", "2.0.2")
			if e != nil {
				t.Fatal(e)
			}
			if e = tx.SavePhase("post-update-pending"); e != nil {
				t.Fatal(e)
			}
			if restored {
				os.WriteFile(target, old, 0755)
			}
			ledger := filepath.Join(d, "current-ledger")
			os.WriteFile(ledger, []byte("current recorded consumption"), 0600)
			if e = SupersedePendingUpdate(target, recovery, "2.0.3"); e != nil {
				t.Fatal(e)
			}
			archived, e := ReadUpdateTransaction(target)
			if e != nil {
				t.Fatal(e)
			}
			previous, e := os.ReadFile(filepath.Join(archived.SupersededRecovery, "previous-executable"))
			if e != nil || !bytes.Equal(previous, old) {
				t.Fatal("original recovery lost")
			}
			os.WriteFile(candidate, []byte("fixed authenticated release"), 0755)
			if _, e = BeginUpdate(target, candidate, recovery, "2.0.2", "2.0.3"); e != nil {
				t.Fatal(e)
			}
			data, _ := os.ReadFile(ledger)
			if string(data) != "current recorded consumption" {
				t.Fatal("ledger rolled back")
			}
			previous, _ = os.ReadFile(filepath.Join(archived.SupersededRecovery, "previous-executable"))
			if !bytes.Equal(previous, old) {
				t.Fatal("superseded backup overwritten")
			}
		})
	}
}
func TestForwardRepairRejectsDowngradeUnknownTargetAndChangedRecovery(t *testing.T) {
	for _, kind := range []string{"downgrade", "unrelated", "backup-changed"} {
		t.Run(kind, func(t *testing.T) {
			d := t.TempDir()
			target := filepath.Join(d, "rovunet")
			candidate := filepath.Join(d, "candidate")
			os.WriteFile(target, []byte("old"), 0755)
			os.WriteFile(candidate, []byte("new"), 0755)
			tx, e := BeginUpdate(target, candidate, "snapshot", "2.0.1", "2.0.2")
			if e != nil {
				t.Fatal(e)
			}
			tx.SavePhase("post-update-pending")
			if kind == "unrelated" {
				os.WriteFile(target, []byte("foreign"), 0755)
			}
			if kind == "backup-changed" {
				os.WriteFile(tx.Backup, []byte("foreign backup"), 0755)
			}
			before, _ := os.ReadFile(updateStatePath(target))
			version := "2.0.3"
			if kind == "downgrade" {
				version = "2.0.1"
			}
			recovery := t.TempDir()
			if err := os.Chmod(recovery, 0700); err != nil {
				t.Fatal(err)
			}
			if SupersedePendingUpdate(target, recovery, version) == nil {
				t.Fatal("unsafe repair accepted")
			}
			after, _ := os.ReadFile(updateStatePath(target))
			if !bytes.Equal(before, after) {
				t.Fatal("refusal changed pending journal")
			}
		})
	}
}
