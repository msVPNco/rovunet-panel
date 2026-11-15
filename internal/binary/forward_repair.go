package binary

import (
	"errors"
	"fmt"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
	"os"
	"path/filepath"
)

// Immutable reviewed legacy manifests bind versions without executing a
// potentially broken executable. Future transactions record both versions.
func ReviewedPanelVersion(hash string) string {
	return map[string]string{
		"edc8c72b5fa384f0c8ce49c724dc121c86e5f811153372c7ba613ff200d0c97c": "2.0.1",
		"1b22d8a99937f1d941612cafefeb8157913b8556ad6bd29366fd0dda17282495": "2.0.1",
		"00d683a35f6229458ff7ee5207fdd6fb72c3d9913cbf73017941df87c04cb741": "2.0.2",
		"6f79746d947d9991453403636c9ce62d0ab2ab72be3cf9116a0dbbbe4f55311d": "2.0.2",
	}[hash]
}

func TransactionCurrentVersion(tx *UpdateTransaction, hash string) string {
	if tx != nil {
		if hash == tx.InstalledSHA256 && tx.InstalledVersion != "" {
			return tx.InstalledVersion
		}
		if hash == tx.PreviousSHA256 && tx.PreviousVersion != "" {
			return tx.PreviousVersion
		}
	}
	return ReviewedPanelVersion(hash)
}

// SupersedePendingUpdate is only called by an already authenticated staged
// installer, under the update lock and after a current coherent backup. It
// repairs forward, never replays the prior executable or restores old ledgers.
func SupersedePendingUpdate(target, recovery, candidateVersion string) error {
	tx, err := ReadUpdateTransaction(target)
	if err != nil {
		return err
	}
	if tx == nil || tx.Phase == "complete" || tx.Phase == "aborted-before-install" {
		return errors.New("no pending update to repair")
	}
	current, err := FileSHA256(target)
	if err != nil {
		return err
	}
	if current != tx.InstalledSHA256 && current != tx.PreviousSHA256 {
		return errors.New("pending target is unrelated; recovery retained")
	}
	pendingVersion := tx.InstalledVersion
	if pendingVersion == "" {
		pendingVersion = ReviewedPanelVersion(tx.InstalledSHA256)
	}
	if pendingVersion == "" {
		return errors.New("pending release version is not independently bound; obtain a reviewed forward recovery package")
	}
	if err := CheckUpgradeOrder(pendingVersion, candidateVersion); err != nil {
		return err
	}
	info, err := os.Lstat(recovery)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("repair needs an existing private recovery directory")
	}
	info, err = os.Lstat(tx.Backup)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("pending recovery executable is missing or non-regular; retained")
	}
	backupHash, err := FileSHA256(tx.Backup)
	if err != nil || backupHash != tx.PreviousSHA256 {
		return errors.New("pending recovery executable digest changed; retained")
	}
	archive, err := os.MkdirTemp(recovery, "superseded-update-")
	if err != nil {
		return err
	}
	if err = safefile.Copy(updateStatePath(target), filepath.Join(archive, "transaction.json"), 0600); err != nil {
		return err
	}
	if err = safefile.Copy(tx.Backup, filepath.Join(archive, "previous-executable"), 0600); err != nil {
		return err
	}
	if copied, e := FileSHA256(filepath.Join(archive, "previous-executable")); e != nil || copied != backupHash {
		return fmt.Errorf("repair archive digest mismatch")
	}
	if err = safefile.SyncDir(archive); err != nil {
		return err
	}
	if err = safefile.SyncDir(recovery); err != nil {
		return err
	}
	tx.SupersededRecovery = archive
	return tx.SavePhase("superseded-forward")
}
