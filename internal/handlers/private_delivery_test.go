package handlers

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/coreinstall"
	"github.com/msVPNco/rovunet-panel/internal/openvpn"
	"github.com/msVPNco/rovunet-panel/internal/protocols"
)

func subscriptionStore(t *testing.T, c *config.Config) openvpn.Store {
	t.Helper()
	old := openVPNDir
	openVPNDir = filepath.Join(t.TempDir(), "vpn")
	t.Cleanup(func() { openVPNDir = old })
	s := openvpn.Store{Dir: openVPNDir, Config: c.Path()}
	ok16(t, s.Init(openvpn.Endpoint{Host: "192.0.2.1", Port: 1194}))
	return s
}

func androidProfile(t *testing.T, u config.UserConfig) []byte {
	t.Helper()
	var raw []byte
	for _, item := range savedSubscription(t, u, "android").Items {
		if item.ID != openvpn.SubscriptionID {
			continue
		}
		b, ok := strings.CutPrefix(item.Link, "ovpn://")
		encoded, suffix, found := strings.Cut(b, "#")
		if raw != nil || !ok || !found || suffix != "OpenVPN%20TCP" {
			t.Fatal("duplicate or malformed private link")
		}
		var err error
		raw, err = base64.StdEncoding.DecodeString(encoded)
		ok16(t, err)
		if !strings.Contains(string(raw), "<key>") {
			t.Fatal("missing client key")
		}
	}
	return raw
}

func TestPrivateOpenVPNUnlimitedLedger(t *testing.T) {
	c, _, _ := unlimitedFixture(t)
	s := subscriptionStore(t, c)
	u := c.Users[0]
	url := SubscriptionURL(c, u)
	ok16(t, installAccounting(c, nil))
	ok16(t, installAccounting(c, nil))
	v := c.Users[0]
	m, _, err := boundAmount(c.ServerID, v)
	ok16(t, err)
	if m.Confirmed != 170 || v.PeriodID != u.PeriodID || v.AccountID != u.AccountID || url == "" || SubscriptionURL(c, v) != url {
		t.Fatal("migration lost identity, URL or counter")
	}
	enroll := func() { ok16(t, userAccessAction(c, discardOutput{}, "openvpn-subscription", v.Username)) }
	enroll()
	raw := androidProfile(t, v)
	if raw == nil {
		t.Fatal("no Android link")
	}
	enroll()
	if string(raw) != string(androidProfile(t, v)) {
		t.Fatal("unexpected reissue")
	}
	for _, client := range []string{"", "windows"} {
		body, err := renderFeed(c, v, client, false)
		ok16(t, err)
		if strings.Contains(string(body), "ovpn://") {
			t.Fatal("non-private disclosure")
		}
	}
	for _, suffix := range []string{".json", ".windows.json"} {
		stat, e := os.Stat(filepath.Join(publicDir(), v.SubToken+suffix))
		ok16(t, e)
		if stat.Mode().Perm() != 0600 {
			t.Fatal("client key is readable outside the service account")
		}
	}
	for _, change := range []func(*config.UserConfig){
		func(x *config.UserConfig) { x.QuotaGB = 1 },
		func(x *config.UserConfig) { x.Donation = true },
		func(x *config.UserConfig) { x.ExpiresAt = time.Now().Add(time.Hour).Format(time.RFC3339) },
		func(x *config.UserConfig) { x.SubToken = strings.Repeat("cd", 16) },
		func(x *config.UserConfig) { x.PeriodID = strings.Repeat("cd", 16) },
		func(x *config.UserConfig) {
			b := *x.SQLiteMeter
			b.Store = strings.Repeat("cd", 16)
			x.SQLiteMeter = &b
		},
	} {
		x := v
		change(&x)
		c.Users[0] = x
		if s.SubscriptionLink(c, x) != "" {
			t.Fatal("ineligible Android credential")
		}
		c.Users[0] = v
	}
	ok16(t, userAccessAction(c, discardOutput{}, "openvpn-revoke", v.Username))
	if androidProfile(t, v) != nil {
		t.Fatal("revoked profile in feed")
	}
	_, err = s.Issue(v.Username)
	ok16(t, err)
	ok16(t, WriteSubscriptions(c, discardOutput{}))
	if androidProfile(t, v) != nil {
		t.Fatal("standalone credential disclosed")
	}
}

func TestPrivateOpenVPNCompleteInventory(t *testing.T) {
	c, _ := twentyProfileSubscriptionFixture(t)
	selected := map[string]bool{}
	for _, p := range completeTransports() {
		selected[p] = true
	}
	var tunnels []config.TunnelConfig
	for _, r := range c.Tunnels {
		if r.Transport == config.TransportVayDNS {
			r.VayDNS = &config.VayDNSConfig{PublicKey: strings.Repeat("12", 32)}
		}
		if r.Transport == config.TransportSoar && r.Backend == config.BackendDirect {
			r.Tag = "soar-direct"
		}
		if selected[r.Transport] {
			tunnels = append(tunnels, r)
		}
	}
	c.Tunnels = tunnels
	ok16(t, os.RemoveAll(coreinstall.Root))
	ok16(t, os.MkdirAll(coreinstall.Root, 0700))
	var installed []string
	var backups int
	ok16(t, ensureCompleteSetupWith(c, discardOutput{}, fixtureSetupOps(t, c, &installed, &backups)))
	ok16(t, ensureTrustSetupWith(c, discardOutput{}, trustFixtureOps(t, c, &installed, &backups)))
	subscriptionStore(t, c)
	u := c.Users[0]
	ok16(t, userAccessAction(c, discardOutput{}, "openvpn-subscription", u.Username))
	for client, want := range map[string]int{"android": 31, "windows": 31} {
		var ids []string
		for _, item := range savedSubscription(t, u, client).Items {
			ids = append(ids, item.ID)
		}
		for _, r := range protocols.Inventory() {
			if !slices.Contains(ids, r.ID) {
				t.Errorf("missing route %s", r.ID)
			}
		}
		timed := u
		timed.ExpiresAt = "2099-01-01T00:00:00Z"
		routes, e := subscriptionItemsForClient(c, timed, client)
		ok16(t, e)
		if len(routes) != 27 {
			t.Fatal("timed route count", len(routes))
		}
		for _, r := range protocols.Inventory() {
			if r.Timed != slices.ContainsFunc(routes, func(item subItem) bool { return item.ID == r.ID }) {
				t.Errorf("timed route mismatch: %s", r.ID)
			}
		}
		t.Log(client, ids)
		if len(ids) != want {
			t.Fatalf("%s got %d want %d", client, len(ids), want)
		}
	}
}

func TestRetryRecordedMeterAndRejectAmbiguousIdentity(t *testing.T) {
	c, _, f := unlimitedFixture(t)
	old := c.Users[0]
	ok16(t, os.Remove(f))
	ok16(t, retryRecordedMeters(c))
	if c.Users[0].SQLiteMeter != nil || !hasPendingMeter(c) {
		t.Fatal("missing sample treated as zero")
	}
	ok16(t, os.WriteFile(f, []byte(`{"alice":200}`), 0600))
	for _, field := range []string{"account", "period", "token", "name"} {
		other := newUser("other", "fixture", 0, 0, time.Now())
		switch field {
		case "account":
			other.AccountID = old.AccountID
		case "period":
			other.PeriodID = old.PeriodID
		case "token":
			other.SubToken = old.SubToken
		case "name":
			other.Username = old.Username
		}
		c.Users = append(c.Users, other)
		if installAccounting(c, nil) == nil {
			t.Fatal("ambiguous migration", field)
		}
		c.Users = c.Users[:1]
	}
	ok16(t, retryRecordedMeters(c))
	ok16(t, retryRecordedMeters(c))
	m, _, e := boundAmount(c.ServerID, c.Users[0])
	ok16(t, e)
	if m.Confirmed != 170 || hasPendingMeter(c) || c.Users[0].SubToken != old.SubToken {
		t.Fatal("incorrect replay")
	}
}

func TestPrivateOpenVPNFiniteModes(t *testing.T) {
	for _, expiry := range []string{"", "2099-01-01T00:00:00Z"} {
		c, _ := finiteFixture25(t)
		c.Users[0].ExpiresAt = expiry
		ok16(t, c.Save())
		ok16(t, BindFiniteAccounting(c))
		var installed []string
		var backups int
		ok16(t, ensureCompleteSetupWith(c, discardOutput{}, fixtureSetupOps(t, c, &installed, &backups)))
		subscriptionStore(t, c)
		if userAccessAction(c, discardOutput{}, "openvpn-subscription", c.Users[0].Username) == nil {
			t.Fatal("finite user received unmetered access")
		}
		for _, platform := range []string{"android", "windows"} {
			feed := savedSubscription(t, c.Users[0], platform)
			if len(feed.Items) != 6 {
				t.Fatalf("expected 6 enforceable routes, got %d", len(feed.Items))
			}
			for _, r := range protocols.Inventory() {
				if r.Quota != slices.ContainsFunc(feed.Items, func(item subItem) bool { return item.ID == r.ID }) {
					t.Errorf("quota route mismatch: %s", r.ID)
				}
			}
		}
	}
}

func TestPrivateOpenVPNSubscriptionIsolation(t *testing.T) {
	c := fixture16(t)
	s := subscriptionStore(t, c)
	u := c.Users[0]
	ok16(t, userAccessAction(c, discardOutput{}, "openvpn-subscription", u.Username))
	if androidProfile(t, c.Users[1]) != nil {
		t.Fatal("other account got a client key")
	}
	path := filepath.Join(s.Dir, u.Username+".ovpn")
	raw, e := os.ReadFile(path)
	ok16(t, e)
	ok16(t, os.WriteFile(path, append(raw, []byte("\nverb 5\n")...), 0600))
	if s.SubscriptionLink(c, u) != "" {
		t.Fatal("non-canonical profile admitted")
	}
	ok16(t, os.WriteFile(path, raw, 0600))
	c.Warp.Enabled = true
	if s.SubscriptionLink(c, u) != "" {
		t.Fatal("published to incompatible front")
	}
	c.Warp.Enabled = false
	c.Users[1].SubToken = u.SubToken
	if s.SubscriptionLink(c, u) != "" {
		t.Fatal("ambiguous token accepted")
	}
}
