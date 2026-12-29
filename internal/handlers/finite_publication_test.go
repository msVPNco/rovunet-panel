package handlers

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFinitePublicationRequiresBothClients(t *testing.T) {
	c, _ := finiteFixture25(t)
	ok16(t, BindFiniteAccounting(c))
	u := c.Users[0]
	names := []string{u.Username}
	for _, ext := range aliasSuffixes {
		t.Run(ext, func(t *testing.T) {
			ok16(t, publishFiniteSubscriptions(c, names, discardOutput{}))
			ok16(t, os.Remove(filepath.Join(publicDir(), u.SubToken+ext)))
			if err := verifyFiniteSubscriptions(c, names); !errors.Is(err, errMissingFiniteOutput) {
				t.Fatal("accepted incomplete publication")
			}
		})
	}
	ok16(t, publishFiniteSubscriptions(c, names, discardOutput{}))
	path := filepath.Join(publicDir(), u.SubToken+".windows"+statusSuffix)
	raw, err := os.ReadFile(path)
	ok16(t, err)
	var st accountStatus
	ok16(t, json.Unmarshal(raw, &st))
	*st.UsedBytes++
	raw, err = json.Marshal(st)
	ok16(t, err)
	ok16(t, os.WriteFile(path, raw, 0644))
	if err := verifyFiniteSubscriptions(c, names); err == nil || strings.Contains(err.Error(), u.SubToken) {
		t.Fatal("mismatched usage accepted or subscription token disclosed")
	}
}

func TestFinitePublicationLossAndRecovery(t *testing.T) {
	c, _ := finiteFixture25(t)
	ok16(t, BindFiniteAccounting(c))
	u := c.Users[0]
	names := []string{u.Username}
	dir := u.SQLiteMeter.Directory
	ok16(t, publishFiniteSubscriptions(c, names, discardOutput{}))
	ok16(t, os.Rename(dir, dir+".retained"))
	if err := publishFiniteSubscriptions(c, names, discardOutput{}); !errors.Is(err, errMissingFiniteOutput) {
		t.Fatal("missing ledger was not detected")
	}
	for _, ext := range aliasSuffixes {
		if _, err := os.Lstat(filepath.Join(publicDir(), u.SubToken+ext)); !os.IsNotExist(err) {
			t.Fatal("unreadable ledger left a public alias")
		}
	}
	ok16(t, os.Rename(dir+".retained", dir))
	ok16(t, publishFiniteSubscriptions(c, names, discardOutput{}))
	amount, _, err := boundAmount(c.ServerID, u)
	ok16(t, err)
	if amount.Confirmed != 170 {
		t.Fatal("ledger regressed on recovery")
	}
}

func TestFinitePublicationExhaustedRetainsOnlyStatus(t *testing.T) {
	c, _ := finiteFixture25(t)
	u := c.Users[0]
	n := u.QuotaBytes()
	raw, err := json.Marshal(accountStatus{AccountID: u.AccountID, PeriodID: u.PeriodID, UsedBytes: &n})
	ok16(t, err)
	ok16(t, os.WriteFile(filepath.Join(publicDir(), u.SubToken+statusSuffix), raw, 0644))
	ok16(t, BindFiniteAccounting(c))
	names := []string{u.Username}
	ok16(t, publishFiniteSubscriptions(c, names, discardOutput{}))
	for _, ext := range []string{".json", ".windows.json", trustSuffix} {
		if _, err := os.Stat(filepath.Join(publicDir(), u.SubToken+ext)); !os.IsNotExist(err) {
			t.Fatal("exhausted account remained downloadable")
		}
	}
	ok16(t, os.WriteFile(filepath.Join(publicDir(), u.SubToken+".json"), []byte("{}"), 0644))
	if verifyFiniteSubscriptions(c, names) == nil {
		t.Fatal("stale depleted subscription accepted")
	}
}
