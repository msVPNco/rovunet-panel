package status

import (
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

// TestProblems: the overview counts exactly what an operator has to act on.
func TestProblems(t *testing.T) {
	snap := Snapshot{
		Tunnels: []TunnelState{
			{Tag: "down", Managed: true},
			{Tag: "up", Managed: true, Active: true},
			{Tag: "ssh", Managed: false, Active: true},
		},
		ManagedTunnels: 2,
		ActiveTunnels:  1,
		RouterNeeded:   true,
		RouterActive:   false,
		Certs: []CertState{
			{Host: "pending.example.com", Missing: true},
			{Host: "ok.example.com", DaysLeft: 30},
			{Host: "soon.example.com", DaysLeft: 3},
		},
		ExpiredUsers: 1,
	}
	// one stopped tunnel, the router, one pending certificate, one expiring
	// certificate and one expired user
	if got := snap.Problems(); got != 5 {
		t.Errorf("Problems = %d, want 5", got)
	}
}

// TestCollectUsers: expiry comes from the stored RFC3339 date, and an
// unreadable date never counts as expired.
func TestCollectUsers(t *testing.T) {
	now := time.Now()
	cfg := &config.Config{Users: []config.UserConfig{
		{Username: "active"},
		{Username: "expired", ExpiresAt: now.Add(-time.Hour).Format(time.RFC3339)},
		{Username: "later", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)},
		{Username: "unreadable", ExpiresAt: "not-a-date"},
	}}
	snap := Collect(cfg, now)
	if snap.Users != 4 {
		t.Errorf("Users = %d, want 4", snap.Users)
	}
	if snap.ExpiredUsers != 1 {
		t.Errorf("ExpiredUsers = %d, want 1", snap.ExpiredUsers)
	}
	if snap.RouterNeeded || snap.RouterActive {
		t.Errorf("router state set without DNS tunnels: %#v", snap)
	}
}

// TestCollectNilConfig keeps a fresh server from panicking in the menu.
func TestCollectNilConfig(t *testing.T) {
	snap := Collect(nil, time.Now())
	if snap.Users != 0 || len(snap.Tunnels) != 0 || snap.Problems() != 0 {
		t.Errorf("nil config snapshot = %#v", snap)
	}
}
