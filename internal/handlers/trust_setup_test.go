package handlers

import (
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/coreinstall"
	"github.com/msVPNco/rovunet-panel/internal/coreplan"
	"github.com/msVPNco/rovunet-panel/internal/geocountry"
)

func trustFixtureOps(t *testing.T, cfg *config.Config, installed *[]string, backups *int) completeSetupOps {
	t.Helper()
	ops := fixtureSetupOps(t, cfg, installed, backups)
	ops.trustReady = func() (bool, error) { return true, nil }
	ops.cert = func(string) (string, string, bool) { return "/etc/ssl/fixture.crt", "/etc/ssl/fixture.key", true }
	return ops
}

func TestTrustSetupAddsToExistingSubscriptionWithoutRekeying(t *testing.T) {
	cfg, _ := twentyProfileSubscriptionFixture(t)
	if err := geocountry.Save(cfg.Path(), geocountry.State{Version: 1, ServerID: cfg.ServerID, Country: "US", Source: "manual", Checked: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for i, protocol := range []string{"mieru-tcp", "mieru-udp"} {
		subscriptionCoreFixture(t, "managed-"+protocol, coreplan.Options{Protocol: protocol, Host: cfg.PublicAddress, Port: 34444+i}, cfg.Users[0])
	}
	if err := WriteSubscriptions(cfg, discardOutput{}); err != nil {
		t.Fatal(err)
	}
	user := cfg.Users[0]
	serverID := cfg.ServerID
	androidURL, windowsURL := SubscriptionURL(cfg, user), WindowsSubscriptionURL(cfg, user)
	before := map[string]subFeed{"android": savedSubscription(t, user, "android"), "windows": savedSubscription(t, user, "windows")}
	var installed []string
	backups := 0
	ops := trustFixtureOps(t, cfg, &installed, &backups)
	if err := ensureTrustSetupWith(cfg, discardOutput{}, ops); err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"android", "windows"} {
		after := savedSubscription(t, user, client)
		if len(after.Items) != len(before[client].Items)+2 {
			t.Fatalf("%s: expected two additive profiles", client)
		}
		members := map[string]string{}
		for _, p := range after.Items {
			members[p.ID] = p.Link
		}
		for _, old := range before[client].Items {
			if members[old.ID] != old.Link {
				t.Fatalf("%s: existing profile changed: %s", client, old.ID)
			}
		}
		for id, quic := range map[string]string{"managed-trusttunnel":"false", "managed-trusttunnel-quic":"true"} {
			u, err := url.Parse(members[id])
			if err != nil || u.Scheme != "trusttunnel" || u.Query().Get("quic") != quic || !strings.HasPrefix(u.Fragment, "🇺🇸 [US] ") {
				t.Fatalf("%s: missing qualified TrustTunnel path %s", client, id)
			}
		}
		for _, id := range []string{"managed-mieru-tcp","managed-mieru-udp"} {
			u, err := url.Parse(members[id])
			if err != nil || u.Scheme != "mierus" || !strings.HasPrefix(u.Fragment, "🇺🇸 [US] ") {
				t.Fatalf("%s: missing Mieru country %s", client, id)
			}
		}
	}
	if !reflect.DeepEqual(user, cfg.Users[0]) || cfg.ServerID != serverID || SubscriptionURL(cfg, cfg.Users[0]) != androidURL || WindowsSubscriptionURL(cfg, cfg.Users[0]) != windowsURL {
		t.Fatal("account identity, quota, credential or subscription URL changed")
	}
	if err := ensureTrustSetupWith(cfg, discardOutput{}, ops); err != nil || len(installed) != 2 || backups != 1 {
		t.Fatalf("repeat setup must be a no-op: %v, %v, backups=%d", err, installed, backups)
	}
	// Explicit existing cores must never be replaced, even when stopped.
	for _, spec := range trustCompleteSpecs {
		m, err := coreinstall.ReadMeta(spec.name)
		if err != nil || m.Protocol != spec.protocol || m.Proto != coreinstall.Proto(spec.protocol) {
			t.Fatalf("unexpected listener for %s", spec.name)
		}
	}
}

func TestTrustSetupPreconditionsAndEligibility(t *testing.T) {
	cfg, _ := twentyProfileSubscriptionFixture(t)
	var installed []string
	backups := 0
	ops := trustFixtureOps(t, cfg, &installed, &backups)
	ops.trustReady = func() (bool, error) { return false, nil }
	if err := ensureTrustSetupWith(cfg, discardOutput{}, ops); err != nil || len(installed) != 0 || backups != 0 {
		t.Fatal("non-opted-in setup touched cores or backup")
	}
	ops.trustReady = func() (bool, error) { return false, errors.New("runtime digest mismatch") }
	if err := ensureTrustSetupWith(cfg, discardOutput{}, ops); err == nil || len(installed) != 0 {
		t.Fatal("corrupt runtime was silently accepted")
	}
	ops.trustReady = func() (bool, error) { return true, nil }
	cfg.Users[0].ExpiresAt = "2099-01-01T00:00:00Z"
	if err := ensureTrustSetupWith(cfg, discardOutput{}, ops); err != nil || len(installed) != 0 {
		t.Fatal("timed account triggered unmetered runtime")
	}
	cfg.Users[0].ExpiresAt, cfg.Users[0].QuotaGB = "", 50
	if err := ensureTrustSetupWith(cfg, discardOutput{}, ops); err != nil || len(installed) != 0 {
		t.Fatal("finite account triggered unmetered runtime")
	}
	cfg.Users[0].QuotaGB = 0
	ops.cert = func(string) (string, string, bool) { return "", "", false }
	if err := ensureTrustSetupWith(cfg, discardOutput{}, ops); err == nil || len(installed) != 0 || backups != 0 {
		t.Fatal("missing TLS did not prevent installation")
	}
	ops.cert = func(string) (string, string, bool) { return "/etc/ssl/fixture.crt", "/etc/ssl/fixture.key", true }
	ops.portFree = func(int, string) error { return errors.New("occupied") }
	if err := ensureTrustSetupWith(cfg, discardOutput{}, ops); err == nil || len(installed) != 0 || backups != 0 {
		t.Fatal("occupied listeners did not prevent installation")
	}
}

func TestTrustSetupPartialFailurePreservesExistingAndResumes(t *testing.T) {
	cfg, _ := twentyProfileSubscriptionFixture(t)
	if err := WriteSubscriptions(cfg, discardOutput{}); err != nil {t.Fatal(err)}
	user:=cfg.Users[0]
	before:=savedSubscription(t,user,"android")
	var installed []string
	backups:=0
	ops:=trustFixtureOps(t,cfg,&installed,&backups)
	install:=ops.install
	ops.install=func(name string,o coreplan.Options,users []config.UserConfig)(string,error){
		if o.Protocol=="trusttunnel-quic"{return "",errors.New("simulated install failure")}
		return install(name,o,users)
	}
	if err:=ensureTrustSetupWith(cfg,discardOutput{},ops);err==nil{t.Fatal("failure not reported")}
	if len(savedSubscription(t,user,"android").Items)!=len(before.Items)+1{t.Fatal("successful mode was not published")}
	ops.install=install
	if err:=ensureTrustSetupWith(cfg,discardOutput{},ops);err!=nil{t.Fatal(err)}
	after:=savedSubscription(t,user,"android")
	if len(after.Items)!=len(before.Items)+2||len(installed)!=2{t.Fatal("retry did not add only missing mode")}
	m:=map[string]string{};for _,p:=range after.Items{m[p.ID]=p.Link}
	for _,p:=range before.Items{if m[p.ID]!=p.Link{t.Fatalf("existing %s changed",p.ID)}}
}
