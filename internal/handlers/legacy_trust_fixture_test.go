package handlers

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/transport"
)

func TestLegacyTrustBothSlipstreamBackendsWithoutV2(t *testing.T) {
	c, certPath, _ := trustFixture25(t)
	c.SubscriptionV2 = false
	u := c.Users[0]
	c.Tunnels = append(c.Tunnels, config.TunnelConfig{
		Tag: "slipstream-ssh", Transport: config.TransportSlipstream,
		Backend: config.BackendSSH, Domain: "ssh-slip.example.test", Enabled: true,
		Slipstream: &config.SlipstreamConfig{Cert: certPath, Key: "DO-NOT-READ-PRIVATE-KEY"},
	})
	before, err := buildFeed(c, u)
	ok16(t, err)
	body, err := buildSubscriptionTrust(c, u)
	ok16(t, err)
	var trust subscriptionTrust
	ok16(t, json.Unmarshal(body, &trust))
	if trust.Version != 1 || trust.Server != c.ServerID || trust.Account != u.AccountID || trust.Period != u.PeriodID || trust.Items == nil || len(trust.Items) != 0 {
		t.Fatal("account binding changed or retired backends advertised")
	}
	if strings.Contains(string(body), "PRIVATE KEY") || strings.Contains(string(body), "DO-NOT-READ") {
		t.Fatal("private material exported")
	}
	var feed subFeed
	ok16(t, json.Unmarshal(before, &feed))
	for _, item := range feed.Items {
		if item.ID == "slipstream-socks" || item.ID == "slipstream-ssh" { t.Fatal("retired backend still in legacy feed") }
	}
	after, err := buildFeed(c, u)
	ok16(t, err)
	if string(before) != string(after) || c.SubscriptionV2 {
		t.Fatal("feed or feature flag changed")
	}
	if dir := os.Getenv("ROVUNET_LEGACY_TRUST_ROUTE_FIXTURE"); dir != "" {
		old := transport.SubscriptionDir
		transport.SubscriptionDir = filepath.Join(dir, "subscriptions")
		defer func() { transport.SubscriptionDir = old }()
		ok16(t, WriteSubscriptions(c, discardOutput{}))
		// Keep synthetic token private to the local fixture; never a customer URL.
		ok16(t, os.WriteFile(filepath.Join(dir, "expected.json"), body, 0600))
		ok16(t, os.WriteFile(filepath.Join(dir, "token.txt"), []byte(u.SubToken), 0600))
	}
}

func TestTrustFiniteAndExpiredAccountsDoNotReceiveSlipstreamItems(t *testing.T) {
	c, certPath, _ := trustFixture25(t)
	c.Tunnels = append(c.Tunnels, config.TunnelConfig{Tag: "slipstream-ssh", Transport: config.TransportSlipstream, Backend: config.BackendSSH, Domain: "ssh-slip.example.test", Enabled: true, Slipstream: &config.SlipstreamConfig{Cert: certPath, Key: "DO-NOT-READ"}})
	u := c.Users[0]
	u.QuotaGB = 1
	body, err := buildSubscriptionTrust(c, u)
	ok16(t, err)
	var trust subscriptionTrust
	ok16(t, json.Unmarshal(body, &trust))
	if len(trust.Items) != 0 {
		t.Fatal("finite account received an unaccounted Slipstream identity")
	}
	old := transport.SubscriptionDir
	transport.SubscriptionDir = t.TempDir()
	defer func() { transport.SubscriptionDir = old }()
	ok16(t, WriteSubscriptions(c, discardOutput{}))
	path := filepath.Join(publicDir(), c.Users[0].SubToken+trustSuffix)
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	c.Users[0].ExpiresAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	ok16(t, WriteSubscriptions(c, discardOutput{}))
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("expired account retained a public trust resource")
	}
}
