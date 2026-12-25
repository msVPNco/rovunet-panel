package handlers

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/coreinstall"
)

const donationPublisher = "/usr/local/libexec/rovunet-publish-free"

func publishDonationUser(cfg *config.Config, out actions.OutputWriter, name string) error {
	info, err := os.Lstat(donationPublisher)
	if err != nil {
		return fmt.Errorf("install and configure the trusted Free catalog publisher before using this action")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !info.Mode().IsRegular() ||
		info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0100 == 0 {
		return fmt.Errorf("install and configure the trusted Free catalog publisher before using this action")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "gift-" + config.NewID()[:12]
	}
	if err := coreinstall.ValidateName(name); err != nil {
		return err
	}
	if err := cfg.RefreshIfChanged(); err != nil {
		return err
	}
	if cfg.GetUser(name) == nil {
		if err := createDonationUser(cfg, out, name); err != nil {
			return err
		}
	} else if err := writeDonationCandidate(cfg, name, out); err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(cfg.Path()), "donations", name+".json")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if err := exec.CommandContext(ctx, donationPublisher, "--candidate", path).Run(); err != nil {
		return fmt.Errorf("Free account %q is saved; publishing failed. Retry this action with the same username", name)
	}
	out.Success("Free catalog published for " + name)
	return nil
}
