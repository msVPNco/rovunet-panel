package handlers

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
)

var errMissingFiniteOutput = errors.New("finite subscription output missing; check quota storage and retry migration")

// A routine refresh deliberately withdraws aliases when the ledger cannot be
// read. That is a safe refresh, but it is not proof of a successful cutover.
func publishFiniteSubscriptions(cfg *config.Config, users []string, out actions.OutputWriter) error {
	for attempt := 0; ; attempt++ {
		if err := WriteSubscriptions(cfg, out); err != nil {
			return err
		}
		err := withPublicationLock(func() error {
			if err := cfg.VerifyCurrentSnapshot(); err != nil {
				return err
			}
			return verifyFiniteSubscriptions(cfg, users)
		})
		// Give a transient missing snapshot one fresh render, never reusing
		// a previous generation or retrying a validation or write error.
		if attempt != 0 || !errors.Is(err, errMissingFiniteOutput) {
			return err
		}
	}
}

func verifyFiniteSubscriptions(cfg *config.Config, users []string) error {
	if subscriptionHost(cfg) == "" {
		return errors.New("finite subscription host unavailable")
	}
	for _, name := range users {
		u := cfg.GetUser(name)
		if u == nil || u.QuotaGB <= 0 || u.SQLiteMeter == nil || !validPublicationID(u.AccountID, u.PeriodID, u.SubToken) {
			return errors.New("finite account binding missing")
		}
		var first accountStatus
		for i, ext := range []string{statusSuffix, ".windows" + statusSuffix} {
			path := filepath.Join(publicDir(), u.SubToken+ext)
			info, err := os.Lstat(path)
			if os.IsNotExist(err) {
				return errMissingFiniteOutput
			}
			if err != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
				return errors.New("invalid finite status file")
			}
			raw, err := os.ReadFile(path)
			var st accountStatus
			if err != nil || json.Unmarshal(raw, &st) != nil || st.Version != 1 || st.Revision < 1 ||
				st.ServerID != cfg.ServerID || st.AccountID != u.AccountID || st.PeriodID != u.PeriodID ||
				st.LimitBytes == nil || *st.LimitBytes != u.QuotaBytes() || st.Metering != meteringPartial ||
				st.UsedBytes == nil || *st.UsedBytes < 0 {
				return errors.New("invalid finite status or quota")
			}
			if i != 0 && !sameStatus(first, st) {
				return errors.New("inconsistent finite subscription statuses")
			}
			first = st
		}
		active := first.Status == statusActive
		if !active && first.Status != statusExpired && first.Status != statusLimitReached {
			return errors.New("unknown finite subscription status")
		}
		for _, ext := range []string{".json", ".windows.json", trustSuffix} {
			info, err := os.Lstat(filepath.Join(publicDir(), u.SubToken+ext))
			if os.IsNotExist(err) {
				if active {
					return errMissingFiniteOutput
				}
				continue
			}
			if !active || err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				return errors.New("unexpected finite subscription output")
			}
		}
	}
	return nil
}
