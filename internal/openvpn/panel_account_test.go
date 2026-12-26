package openvpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

func previewAccount() config.UserConfig {
	return config.UserConfig{
		Username: "fixture", AccountID: strings.Repeat("a", 32), PeriodID: strings.Repeat("b", 32),
	}
}

func previewConfig(t *testing.T, users ...config.UserConfig) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := config.Default()
	cfg.Users = users
	if err := cfg.SaveTo(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPanelClientAdmission(t *testing.T) {
	account := previewAccount()
	principal := account.AccountID + account.PeriodID
	path := previewConfig(t, account)
	if err := VerifyPanelClient(path, principal); err != nil {
		t.Fatal(err)
	}

	for _, variant := range []struct {
		name   string
		change func(*config.UserConfig)
	}{
		{"period changed", func(u *config.UserConfig) { u.PeriodID = strings.Repeat("c", 32) }},
		{"finite", func(u *config.UserConfig) { u.QuotaGB = 50 }},
		{"expiring", func(u *config.UserConfig) { u.ExpiresAt = "2099-01-01T00:00:00Z" }},
		{"donation", func(u *config.UserConfig) { u.Donation = true }},
		{"metered legacy", func(u *config.UserConfig) {
			u.SQLiteMeter = &config.SQLiteBinding{Directory: "/test", Store: "fixture"}
		}},
		{"federated", func(u *config.UserConfig) { u.FederationGrant = "fixture-grant" }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			mutated := account
			variant.change(&mutated)
			if err := VerifyPanelClient(previewConfig(t, mutated), principal); err == nil {
				t.Fatal("an ineligible account was admitted")
			}
		})
	}
	for _, denied := range []string{account.Username, principal[:63], strings.Repeat("c", 64)} {
		if err := VerifyPanelClient(path, denied); err == nil {
			t.Fatal("unknown identity was admitted")
		}
	}
	if err := VerifyPanelClient(previewConfig(t), principal); err == nil {
		t.Fatal("removed account was admitted")
	}
	if err := os.WriteFile(path+".carry.pending", []byte(`{"User":"fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPanelClient(path, principal); err == nil {
		t.Fatal("account on hold was admitted")
	}
}

func TestOpenVPNEnginePanelAdmission(t *testing.T) {
	engine, panel := os.Getenv("ROVUNET_TEST_OPENVPN"), os.Getenv("ROVUNET_TEST_PANEL")
	if engine == "" || panel == "" {
		t.Skip("set the OpenVPN 2.6 and test panel executable paths")
	}
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := NewAuthority(now.Add(-time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.IssueServer("rovunet-test-server", now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	account := previewAccount()
	path := previewConfig(t, account)
	client, err := ca.IssuePanelClient(path, account.AccountID, account.PeriodID, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	crl, err := ca.RevocationList(1, now, now.Add(time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	finite := account
	finite.QuotaGB = 50
	finitePath := previewConfig(t, finite)
	if _, err := ca.IssuePanelClient(finitePath, account.AccountID, account.PeriodID, now, now.Add(time.Hour)); err == nil {
		t.Fatal("the panel issued a certificate for a limited account")
	}
	for _, entry := range []struct{ name, config, want string }{
		{"valid", path, ""},
		{"removed", previewConfig(t), "VERIFY SCRIPT ERROR"},
		{"limited after issuance", finitePath, "VERIFY SCRIPT ERROR"},
	} {
		t.Run(entry.name, func(t *testing.T) {
			hook := panel + " openvpn-verify-client --config " + entry.config
			runEngineCase(t, engine, ca.CertificatePEM(), server, client, crl, entry.want, false, hook)
		})
	}
}
