package handlers

import (
	"encoding/json"
	"github.com/msVPNco/rovunet-panel/internal/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestStaleBootstrapRetiresOnlyAfterBoundCompletedForwardUpdate(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "rovunet")
	candidate := filepath.Join(d, "candidate")
	recovery := t.TempDir()
	if err := os.Chmod(recovery, 0700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(target, []byte("old"), 0755)
	old, _ := binary.FileSHA256(target)
	receipt := filepath.Join(d, ".rovunet-install-state.json")
	data, _ := json.Marshal(map[string]any{"schema": 1, "sha256": old, "phase": "verified-before-replace"})
	os.WriteFile(receipt, data, 0600)
	os.WriteFile(candidate, []byte("new"), 0755)
	tx, e := binary.BeginUpdate(target, candidate, recovery, "2.0.2", "2.0.3")
	if e != nil {
		t.Fatal(e)
	}
	if completeBootstrapAt(target) == nil {
		t.Fatal("retired before update completed")
	}
	if _, e = os.Stat(receipt); e != nil {
		t.Fatal("pending receipt lost")
	}
	if e = tx.SavePhase("complete"); e != nil {
		t.Fatal(e)
	}
	if e = completeBootstrapAt(target); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(receipt); !os.IsNotExist(e) {
		t.Fatal("stale receipt left")
	}
	got, e := os.ReadFile(filepath.Join(recovery, "bootstrap-receipt-retired.json"))
	if e != nil || string(got) != string(data) {
		t.Fatal("original receipt not retained")
	}
	if e = completeBootstrapAt(target); e != nil {
		t.Fatal("retry not idempotent")
	}
}
