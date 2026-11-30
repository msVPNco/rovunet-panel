// Package selfinstall keeps the running panel binary at the path every
// service unit is written from.
//
// The installer can be started from anywhere ("sudo ./rovunet-linux-amd64
// install"). Units that run the panel itself — naive's
// "ExecStartPre=+<panel> subscriptions-before-serve", StunTLS, VLESS, the DNS
// router — then point at a file under /root that the operator deletes, and
// systemd reports only "status=203/EXEC" when the unit starts. Placing the
// verified running binary at config.DefaultBinDir/rovunet before any unit is
// written removes that failure mode.
package selfinstall

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

// Target is the canonical panel path that service units use.
func Target() string { return filepath.Join(config.DefaultBinDir, "rovunet") }

// Ensure makes the running binary available at Target. It never overwrites an
// existing binary: an upgrade replaces that file itself, and a second copy
// could race with it. Returns the path units should use and whether this call
// created it.
//
// An unprivileged run cannot own /usr/local/bin. It then leaves everything as
// it is and returns the running path, which config.SelfPath would pick anyway;
// no unit is written with a path that does not exist.
func Ensure() (string, bool, error) {
	target := Target()
	if info, err := os.Stat(target); err == nil && info.Mode().IsRegular() {
		return target, false, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", false, fmt.Errorf("resolve the running panel binary: %w", err)
	}
	if real, evalErr := filepath.EvalSymlinks(self); evalErr == nil {
		self = real
	}
	if self == target {
		return target, false, nil
	}
	if os.Geteuid() != 0 {
		return self, false, nil
	}
	if err := copyFile(self, target); err != nil {
		return "", false, fmt.Errorf("place the panel binary at %s (service units run it, and start with 203/EXEC without it): %w", target, err)
	}
	return target, true, nil
}

func copyFile(source, target string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	// Write next to the target and rename, so a unit started in between never
	// sees a half-written binary.
	temp, err := os.CreateTemp(dir, ".rovunet-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	cleanup := func() { _ = temp.Close(); _ = os.Remove(name) }
	if _, err := io.Copy(temp, in); err != nil {
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0755); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, target); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
