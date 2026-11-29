package handlers

import (
	"strings"
	"testing"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/i18n"
	"github.com/msVPNco/rovunet-panel/internal/status"
)

// english makes the rendered text deterministic whatever the environment says.
func english(t *testing.T) {
	t.Helper()
	previous := i18n.Current()
	i18n.Set(i18n.EN)
	t.Cleanup(func() { i18n.Set(previous) })
}

func fakeDeps(portOpen, userOK, stubOff bool) doctorDeps {
	return doctorDeps{
		port:         func(int, string) bool { return portOpen },
		userExists:   func(string) (bool, error) { return userOK, nil },
		stubDisabled: func() bool { return stubOff },
	}
}

// TestDoctorFindsStoppedTunnelAndRouter: a stopped tunnel, a stopped router
// and a closed port 53 are four failures, and the only safe fix is the router.
func TestDoctorFindsStoppedTunnelAndRouter(t *testing.T) {
	english(t)
	cfg := &config.Config{Tunnels: []config.TunnelConfig{{
		Tag: "dnstt", Transport: config.TransportDNSTT, Domain: "t.example.com", Port: 5310, Enabled: true,
	}}}
	snap := status.Snapshot{
		Tunnels:        []status.TunnelState{{Tag: "dnstt", Transport: config.TransportDNSTT, Managed: true}},
		ManagedTunnels: 1,
		DNSTunnels:     1,
		RouterNeeded:   true,
	}
	checks := doctorChecks(cfg, snap, fakeDeps(false, true, true))
	text, ok, warn, fail := renderDoctor(checks)
	if ok != 1 || warn != 0 || fail != 4 {
		t.Fatalf("counts ok=%d warn=%d fail=%d\n%s", ok, warn, fail, text)
	}
	for _, want := range []string{"[fail]", "service dnstt", "dns router", "port 53/udp"} {
		if !strings.Contains(text, want) {
			t.Errorf("doctor output is missing %q:\n%s", want, text)
		}
	}
	if fixes := fixIDs(checks); len(fixes) != 1 || fixes[0] != "dnsrouter" {
		t.Errorf("fixes = %v, want [dnsrouter]", fixes)
	}
}

// TestDoctorHealthy: an active tunnel with a valid certificate has nothing to
// report and offers no fix.
func TestDoctorHealthy(t *testing.T) {
	english(t)
	cfg := &config.Config{Tunnels: []config.TunnelConfig{{
		Tag: "naive", Transport: config.TransportNaive, Domain: "example.com",
		Naive: &config.NaiveConfig{Port: 443}, Enabled: true,
	}}}
	snap := status.Snapshot{
		Tunnels:        []status.TunnelState{{Tag: "naive", Transport: config.TransportNaive, Managed: true, Active: true}},
		ManagedTunnels: 1,
		ActiveTunnels:  1,
		Certs:          []status.CertState{{Host: "example.com", DaysLeft: 60}},
	}
	checks := doctorChecks(cfg, snap, fakeDeps(true, true, true))
	text, warn, fail := doctorCounts(checks)
	if warn != 0 || fail != 0 {
		t.Fatalf("warn=%d fail=%d\n%s", warn, fail, text)
	}
	if !strings.Contains(text, i18n.T(i18n.DoctorHealthy)) {
		t.Errorf("healthy output = %q", text)
	}
	if len(fixIDs(checks)) != 0 {
		t.Errorf("healthy server offered a fix: %v", fixIDs(checks))
	}
}

// TestDoctorCertStates: pending is a warning, expired is a failure, soon is a
// warning and a comfortable date is fine.
func TestDoctorCertStates(t *testing.T) {
	english(t)
	cfg := &config.Config{}
	snap := status.Snapshot{Certs: []status.CertState{
		{Host: "pending.example.com", Missing: true},
		{Host: "expired.example.com", DaysLeft: -1},
		{Host: "soon.example.com", DaysLeft: 5},
		{Host: "fine.example.com", DaysLeft: 40},
	}}
	checks := doctorChecks(cfg, snap, fakeDeps(true, true, true))
	text, warn, fail := doctorCounts(checks)
	// warnings: no tunnels configured, pending certificate, soon certificate
	if warn != 3 || fail != 1 {
		t.Fatalf("warn=%d fail=%d\n%s", warn, fail, text)
	}
	if !strings.Contains(text, "EXPIRED") {
		t.Errorf("expired certificate not called out:\n%s", text)
	}
}

// TestDoctorSkipsDNSRecordsWithoutDeps: the DNS check is optional, so a unit
// test never touches the network.
func TestDoctorSkipsDNSRecordsWithoutDeps(t *testing.T) {
	english(t)
	cfg := &config.Config{Tunnels: []config.TunnelConfig{{
		Tag: "naive", Transport: config.TransportNaive, Domain: "example.com", Enabled: true,
	}}}
	snap := status.Snapshot{Certs: []status.CertState{{Host: "example.com", DaysLeft: 40}}}
	for _, c := range doctorChecks(cfg, snap, fakeDeps(true, true, true)) {
		if c.Label == "dns records" {
			t.Fatal("DNS records checked without deps")
		}
	}
}

// doctorCounts is the part of renderDoctor the tests assert on.
func doctorCounts(checks []doctorCheck) (string, int, int) {
	text, _, warn, fail := renderDoctor(checks)
	return text, warn, fail
}
