package setup

import (
	"reflect"
	"testing"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

// TestDeriveDomains: one base domain yields the exact hostname table the
// installer used to ask for, one question at a time.
func TestDeriveDomains(t *testing.T) {
	base := "example.com"
	got := deriveDomains(base, profileTunnels(ProfileDNS))
	want := map[string]string{
		domainKey(config.TransportDNSTT, config.BackendSOCKS):      "t.example.com",
		domainKey(config.TransportDNSTT, config.BackendSSH):        "ts.example.com",
		domainKey(config.TransportVayDNS, config.BackendSOCKS):     "v.example.com",
		domainKey(config.TransportVayDNS, config.BackendSSH):       "vs.example.com",
		domainKey(config.TransportSoar, config.BackendDirect):      "r.example.com",
		domainKey(config.TransportSoar, config.BackendSSH):         "rs.example.com",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("deriveDomains = %#v, want %#v", got, want)
	}
}

// TestFullProfileHostnames covers the NaiveProxy hostname and the standalone
// VLESS hostname kept in case no NaiveProxy tunnel is created.
func TestFullProfileHostnames(t *testing.T) {
	plan := &Plan{
		BaseDomain: "example.net",
		Tunnels:    profileTunnels(ProfileFull),
		Domains:    deriveDomains("example.net", profileTunnels(ProfileFull)),
	}
	if got := plan.DomainFor(config.TransportNaive, config.BackendSOCKS); got != "example.net" {
		t.Errorf("naive host = %q, want the base domain", got)
	}
	if got := plan.DomainFor(config.TransportVLESS, config.BackendDirect); got != "cdn.example.net" {
		t.Errorf("vless host = %q, want cdn.example.net", got)
	}
	if got := plan.DomainFor(config.TransportStunTLS, config.BackendSSH); got != "" {
		t.Errorf("stuntls host = %q, want none", got)
	}
}

// TestDomainFallbacks: a caller that only knows the transport still gets a
// hostname, and an unknown transport gets none.
func TestDomainFallbacks(t *testing.T) {
	plan := &Plan{
		Tunnels: profileTunnels(ProfileDNS),
		Domains: deriveDomains("example.com", profileTunnels(ProfileDNS)),
	}
	if got := plan.DomainForTransport(config.TransportDNSTT); got != "t.example.com" {
		t.Errorf("dnstt primary = %q, want t.example.com", got)
	}
	if got := plan.DomainFor(config.TransportDNSTT, "both"); got != "t.example.com" {
		t.Errorf("dnstt/both = %q, want the first hostname", got)
	}
	if got := plan.DomainFor(config.TransportNaive, config.BackendSOCKS); got != "" {
		t.Errorf("naive is not in the DNS profile, got %q", got)
	}
}

// TestProfileMatrix: every profile creates the backends the contract expects.
func TestProfileMatrix(t *testing.T) {
	cases := []struct {
		profile   Profile
		transport string
		backends  []string
	}{
		{ProfileFull, config.TransportDNSTT, []string{config.BackendSOCKS, config.BackendSSH}},
		{ProfileFull, config.TransportSoar, []string{config.BackendDirect, config.BackendSSH}},
		{ProfileFast, config.TransportDNSTT, []string{config.BackendSOCKS}},
		{ProfileFast, config.TransportNaive, []string{config.BackendSOCKS}},
		{ProfileDNS, config.TransportDNSTT, []string{config.BackendSOCKS, config.BackendSSH}},
	}
	for _, c := range cases {
		if got := (&Plan{Tunnels: profileTunnels(c.profile)}).BackendsFor(c.transport); !reflect.DeepEqual(got, c.backends) {
			t.Errorf("%s %s backends = %v, want %v", c.profile, c.transport, got, c.backends)
		}
	}
	if got := profileCores(ProfileFast); !reflect.DeepEqual(got, []string{"reality"}) {
		t.Errorf("fast cores = %v, want reality", got)
	}
	if got := profileCores(ProfileFull); got != nil {
		t.Errorf("full cores = %v, want none (complete setup adds them)", got)
	}
}

// TestTransportList: a transport with two backends appears once, in order.
func TestTransportList(t *testing.T) {
	plan := &Plan{Tunnels: profileTunnels(ProfileDNS)}
	want := []string{
		config.TransportDNSTT,
		config.TransportVayDNS,
		config.TransportSoar,
	}
	if got := plan.TransportList(); !reflect.DeepEqual(got, want) {
		t.Errorf("TransportList = %v, want %v", got, want)
	}
	if plan.TunnelCount() != 6 {
		t.Errorf("TunnelCount = %d, want 6", plan.TunnelCount())
	}
}

// TestValidateBaseDomain accepts real domains and rejects what cannot become
// a hostname. A domain that does not resolve yet is valid: records are
// created after the install.
func TestValidateBaseDomain(t *testing.T) {
	good := []string{"example.com", "vpn.example.co.uk", "my-domain.example.com", "xn--mgba3a4f16a.ir"}
	for _, d := range good {
		if err := ValidateBaseDomain(d); err != nil {
			t.Errorf("ValidateBaseDomain(%q) = %v, want nil", d, err)
		}
	}
	bad := []string{"", "example", "exa mple.com", "example..com", "-example.com", "example-.com", "https://example.com", "user@example.com"}
	for _, d := range bad {
		if err := ValidateBaseDomain(d); err == nil {
			t.Errorf("ValidateBaseDomain(%q) = nil, want an error", d)
		}
	}
}

// TestNormalizeDomain: case and a trailing root dot are not a new domain.
func TestNormalizeDomain(t *testing.T) {
	if got := NormalizeDomain("  Example.COM. "); got != "example.com" {
		t.Errorf("NormalizeDomain = %q, want example.com", got)
	}
}

// quietOutput swallows the review screen so a test only asserts behaviour.
type quietOutput struct{}

func (quietOutput) Info(string)    {}
func (quietOutput) Success(string) {}
func (quietOutput) Warning(string) {}
func (quietOutput) Error(string)   {}
func (quietOutput) Print(string)   {}

// TestPrintPlanAsksNothing: a dry run answers the whole plan from --profile
// and --domain. Asking for an account here is what made `--print-plan` hang on
// a server with no terminal.
func TestPrintPlanAsksNothing(t *testing.T) {
	plan, err := Collect(config.Default(), quietOutput{}, map[string]string{
		"profile":    string(ProfileFast),
		"domain":     "example.com",
		"print-plan": "true",
	})
	if err != nil {
		t.Fatalf("Collect = %v, want no error", err)
	}
	if plan == nil {
		t.Fatal("Collect returned no plan")
	}
	if plan.CreateUser || plan.Username != "" {
		t.Errorf("dry run chose an account (%q, create=%v); it should ask nothing", plan.Username, plan.CreateUser)
	}
	if plan.BaseDomain != "example.com" {
		t.Errorf("BaseDomain = %q", plan.BaseDomain)
	}
	if len(plan.Domains) == 0 {
		t.Error("dry run produced no hostnames")
	}
}

// TestYesPicksDefaultAccount: an unattended install must not wait for a
// username either.
func TestYesPicksDefaultAccount(t *testing.T) {
	plan, err := Collect(config.Default(), quietOutput{}, map[string]string{
		"profile": string(ProfileFast),
		"domain":  "example.com",
		"yes":     "true",
	})
	if err != nil {
		t.Fatalf("Collect = %v, want no error", err)
	}
	if !plan.CreateUser || plan.Username == "" {
		t.Fatalf("unattended install chose no account (username=%q create=%v)", plan.Username, plan.CreateUser)
	}
	if plan.Password == "" {
		t.Error("unattended install generated no password")
	}
}

// TestDefaultUsernameSkipsTaken: the default account must be free.
func TestDefaultUsernameSkipsTaken(t *testing.T) {
	cfg := config.Default()
	cfg.Users = append(cfg.Users, config.UserConfig{Username: "user1"})
	got := defaultUsername(cfg)
	if got == "user1" {
		t.Fatalf("defaultUsername = %q, want a free name", got)
	}
}

func TestRetiredSlipstreamNotProvisionedByAnyProfile(t *testing.T) {
	for _, profile := range []Profile{ProfileFull, ProfileFast, ProfileDNS} {
		for _, tunnel := range profileTunnels(profile) {
			if tunnel.Transport == config.TransportSlipstream {
				t.Fatalf("retired Slipstream in %s", profile)
			}
		}
	}
}
