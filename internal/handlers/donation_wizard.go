package handlers

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/i18n"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
)

//go:embed freepublisher/publish_from_panel.py freepublisher/v2.py
var freeScripts embed.FS

var generatedDonationName = regexp.MustCompile(`^gift-[0-9a-f]{12}$`)

func runBundledPublisher(settings, mode, candidate string) error {
	if _, err := os.Lstat(settings); errors.Is(err, os.ErrNotExist) {
		return errors.New(uiText("Free publisher authorization is missing on this server.", "مجوز ناشر Free روی این سرور تنظیم نشده است."))
	} else if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "rovunet-free-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for _, name := range []string{"v2.py", "publish_from_panel.py"} {
		b, err := freeScripts.ReadFile("freepublisher/" + name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			return err
		}
	}
	panel, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"-B", "-E", "-s", filepath.Join(dir, "publish_from_panel.py"),
		"--config", settings, "--panel", panel, mode}
	if mode == "--candidate" {
		args = append(args, candidate)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if err := exec.CommandContext(ctx, "/usr/bin/python3", args...).Run(); err != nil {
		if mode == "--check" {
			return errors.New(uiText("Free publisher not ready. Check its credentials, catalog access and Python cryptography support.",
				"ناشر Free آماده نیست. دسترسی مخزن، کلیدهای کاتالوگ و پیش‌نیاز Python را بررسی کنید."))
		}
		return errors.New(uiText("The signed catalog update could not be confirmed.", "به‌روزرسانی کاتالوگ امضاشده تأیید نشد."))
	}
	return nil
}

// Lock the single pending donation across panel processes. The saved name is
// the idempotency key before any change, including a committed catalog push.
func finishQueuedDonation(dir string, prepare, publish func(string) error) error {
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkLocalPath(dir, 0700, true, os.Geteuid()); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "publish.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := verifyLocalFile(lock, 0600, os.Geteuid()); err != nil {
		return err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New(uiText("A Free donation is already being processed.", "یک اهدا در حال انجام است."))
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	path := filepath.Join(dir, "pending")
	b, err := readLocalPrivate(path, 64, os.Geteuid())
	name := strings.TrimSpace(string(b))
	if errors.Is(err, os.ErrNotExist) {
		name = "gift-" + config.NewID()[:12]
		if err := safefile.Write(path, []byte(name+"\n"), 0600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if !generatedDonationName.MatchString(name) {
		return errors.New("invalid pending Free donation")
	}
	if err := prepare(name); err != nil {
		return fmt.Errorf("%s: %w", uiText("Donation kept for retry. Choose the same menu option again", "اهدا برای ادامه محفوظ است. دوباره همین گزینه را بزنید"), err)
	}
	if err := publish(name); err != nil {
		return fmt.Errorf("%s: %w", uiText("Donation kept for retry. Choose the same menu option again", "اهدا برای ادامه محفوظ است. دوباره همین گزینه را بزنید"), err)
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return safefile.SyncDir(dir)
}

func donateFromMenu(cfg *config.Config, out actions.OutputWriter) error {
	settings := filepath.Join(filepath.Dir(cfg.Path()), "free-publish.json")
	if err := runBundledPublisher(settings, "--check", ""); err != nil {
		return err
	}
	if err := finishQueuedDonation(filepath.Join(filepath.Dir(cfg.Path()), "free-donation"), func(name string) error {
		if err := cfg.RefreshIfChanged(); err != nil {
			return err
		}
		u := cfg.GetUser(name)
		if u == nil {
			return createDonationUser(cfg, discardOutput{}, name)
		}
		if _, _, err := donationWindow(*u, time.Now()); err != nil {
			return err
		}
		if u.SQLiteMeter == nil {
			// A saved account may have stopped before its initial meter was
			// installed. Existing accounting receipts decide what can resume.
			if err := finishNewUserAccounting(cfg, nil); err != nil {
				return err
			}
		}
		return writeDonationCandidate(cfg, name, discardOutput{})
	}, func(name string) error {
		path := filepath.Join(filepath.Dir(cfg.Path()), "donations", name+".json")
		return runBundledPublisher(settings, "--candidate", path)
	}); err != nil {
		return err
	}
	out.Success(uiText("Free connection published. One shared 50 GiB allowance, no expiry.",
		"اتصال رایگان منتشر شد. حجم مشترک ۵۰ گیبی‌بایت، بدون تاریخ انقضا."))
	return nil
}

func uiText(en, fa string) string {
	if i18n.Current() == i18n.FA {
		return fa
	}
	return en
}
