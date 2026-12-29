package openvpn

import (
	"bytes"
	_ "embed"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
)

//go:embed rovunet-openvpn-internet@.service
var InternetTemplate string

const autoState = "automatic-interface"

func (s Store) AutomaticInterface() (string, error) {
	data, err := s.read(autoState)
	if err != nil {
		return "", err
	}
	wan := string(data)
	if _, err := internetRules(wan); err != nil {
		return "", err
	}
	return wan, nil
}

func (s Store) MarkAutomatic(wan string) error {
	if _, err := internetRules(wan); err != nil {
		return err
	}
	if err := private(s.Dir, true); err != nil {
		return err
	}
	return safefile.Write(s.file(autoState), []byte(wan), 0600)
}

func (s Store) lockProfiles(work func() error) error {
	if err := private(s.Dir, true); err != nil {
		return err
	}
	lock, err := os.OpenFile(s.file(".profiles.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	return work()
}

func revokedFilename(u config.UserConfig) string {
	return ".revoked-" + u.AccountID + u.PeriodID
}

func (s Store) revoked(u config.UserConfig) bool {
	_, err := os.Lstat(s.file(revokedFilename(u)))
	return !os.IsNotExist(err)
}

// AutoEnroll reuses current canonical credentials. A manually revoked account
// stays revoked across refresh, token rotation, restart and repeated updates.
func (s Store) AutoEnroll(cfg *config.Config, u config.UserConfig) error {
	if config.ValidateUsername(u.Username) != nil || eligibleAccount(cfg, u.AccountID+u.PeriodID) == nil || !validSubscription(cfg, u) {
		return nil
	}
	return s.lockProfiles(func() error {
		if s.revoked(u) {
			return nil
		}
		if err := cfg.VerifyCurrentSnapshot(); err != nil {
			return err
		}
		if s.SubscriptionLink(cfg, u) != "" {
			return nil
		}
		name := u.Username + ".ovpn"
		raw, err := s.read(name)
		if os.IsNotExist(err) {
			_, err = s.issue(u.Username, true)
			return err
		}
		if err != nil {
			return err
		}

		// Check the exact file produced by this panel. In particular, do not
		// publish local custom directives or carry a stale token's key forward.
		profile := raw
		wasEnrolled := bytes.HasPrefix(raw, []byte(subscriptionPrefix))
		if wasEnrolled {
			_, profile, _ = bytes.Cut(raw, []byte("\n"))
		}
		leaf, err := s.canonicalProfile(profile)
		if err != nil {
			return err
		}
		now := time.Now()
		if leaf.Subject.CommonName == u.AccountID+u.PeriodID && !now.Before(leaf.NotBefore) &&
			now.Before(leaf.NotAfter) && !wasEnrolled {
			if _, err := s.serverExpiry(now); err != nil {
				return err
			}
			return safefile.Write(s.file(name), append([]byte(marker(cfg, u)), profile...), 0600)
		}
		// A mismatched token/period or expired certificate can no longer
		// authenticate. Issuing a new leaf cannot revive the old one.
		_, err = s.issue(u.Username, true)
		return err
	})
}

func InstallInternetUnit(path string) error {
	template := InternetTemplate
	raw, err := os.Lstat(path)
	if err == nil {
		if !raw.Mode().IsRegular() || raw.Mode().Perm()&0022 != 0 ||
			raw.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errors.New("unsafe existing OpenVPN systemd template")
		}
		file, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(file) != template {
			return errors.New("custom OpenVPN service template requires review")
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rovunet-openvpn-unit-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := io.WriteString(tmp, template)
	err = errors.Join(writeErr, tmp.Chmod(0644), tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	if err = os.Link(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}
