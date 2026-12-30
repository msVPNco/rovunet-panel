package handlers

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/clientexport"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/quota"
)

func donationUserFixture(now time.Time) config.UserConfig {
	return config.UserConfig{
		Username: "gift-fixture", Password: "synthetic-secret", Donation: true,
		AccountID: strings.Repeat("da", 16), PeriodID: strings.Repeat("db", 16),
		SubToken: strings.Repeat("dc", 16), QuotaGB: 50,
		DonationCreatedAt: now.UTC().Format(time.RFC3339),
	}
}

func legacyDonationFixture(t *testing.T) (*config.Config, *quota.Store, quota.Key) {
	t.Helper()
	isolatedSubscriptions(t)
	cfg := subTestConfig()
	u := donationUserFixture(time.Now())
	dir := filepath.Join(t.TempDir(), "ledger")
	store, err := quota.Create(context.Background(), dir, cfg.ServerID, "free-config-fixture")
	ok16(t, err)
	t.Cleanup(func() { store.Close() })
	key := quota.Key{Account: u.AccountID, Period: u.PeriodID}
	ok16(t, store.NewPeriod(context.Background(), key, u.QuotaBytes()))
	ok16(t, store.FinishBootstrap(dir))
	u.SQLiteMeter = &config.SQLiteBinding{Directory: dir, Store: "free-config-fixture"}
	cfg.AddUser(u)
	secret := filepath.Join(t.TempDir(), "vless-secret")
	ok16(t, os.WriteFile(secret, []byte(strings.Repeat("17", 32)), 0600))
	cfg.Tunnels = append(cfg.Tunnels,
		config.TunnelConfig{Tag: "vless", Enabled: true, Transport: config.TransportVLESS, Domain: "fixture.test", VLESS: &config.VLESSConfig{Port: 443, Path: "/ws", Front: "naive", SecretFile: secret, TLS: true, CDN: true}},
		config.TunnelConfig{Tag: "direct-ssh", Enabled: true, Transport: config.TransportSSH, Backend: config.BackendSSH},
		config.TunnelConfig{Tag: "slipstream-socks", Enabled: true, Transport: config.TransportSlipstream, Backend: config.BackendSOCKS},
	)
	ok16(t, cfg.SaveTo(filepath.Join(t.TempDir(), "config.json")))
	ok16(t, WriteSubscriptions(cfg, discardOutput{}))
	return cfg, store, key
}

func TestRetiredFreeDoesNotAffectOrdinaryFiniteProfiles(t *testing.T) {
	cfg, _, _ := legacyDonationFixture(t)
	user := *cfg.GetUser("gift-fixture")
	opts := clientexport.Options{Format: "standard", Client: "android", StatsWorking: statsWorking}
	donation, err := clientexport.Build(cfg, user, cfg.Tunnels, opts)
	ok16(t, err)
	user.Donation = false
	ordinary, err := clientexport.Build(cfg, user, cfg.Tunnels, opts)
	ok16(t, err)
	if len(donation) != 0 || len(ordinary) == 0 {
		t.Fatal("legacy Free must have no routes while ordinary finite access remains available")
	}
}

func TestArchivedFreeAccountCannotRenew(t *testing.T) {
	legacy := config.ArchivedUser{UserConfig: donationUserFixture(time.Now()), Reason: "traffic limit"}
	cfg := &config.Config{Archived: []config.ArchivedUser{legacy}}
	err := renewUser(cfg, discardOutput{}, legacy.Username, "0", "50")
	if err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("expected the retired Free account to be rejected, got %v", err)
	}
	if len(cfg.Users) != 0 || !reflect.DeepEqual(cfg.Archived, []config.ArchivedUser{legacy}) {
		t.Fatal("renewing a retired account modified stored records")
	}
}

func TestRetiredFreeActionsCannotBeInvoked(t *testing.T) {
	action, ok := actions.Get(actions.SystemUsers)
	if !ok {
		t.Fatal("Users action is missing")
	}
	for _, input := range action.Inputs {
		for _, option := range input.Options {
			if strings.HasPrefix(option.Value, "donat") {
				t.Fatalf("retired action is still registered: %s", option.Value)
			}
		}
		for _, value := range input.DependsOnValues {
			if strings.HasPrefix(value, "donat") {
				t.Fatalf("retired action is still in dependencies: %s", value)
			}
		}
	}
	for _, value := range []string{"donate", "donate-now", "donation-export", "donation-publish"} {
		cfg := &config.Config{}
		ctx := &actions.Context{Config: cfg, Output: discardOutput{}, Args: map[string]string{"action": value}}
		err := handleSystemUsers(ctx)
		if err == nil || !strings.Contains(err.Error(), "unknown user action") || len(cfg.Users) != 0 {
			t.Fatalf("retired action %q did not fail before changing accounts: %v", value, err)
		}
	}
}
