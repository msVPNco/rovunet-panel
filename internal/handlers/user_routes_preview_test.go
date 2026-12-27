package handlers

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/keys"
)

func TestUserRoutesPreview(t *testing.T) {
	isolatedSubscriptions(t)
	cfg := subTestConfig()
	u := cfg.Users[0]
	secret := filepath.Join(t.TempDir(), "vless.secret")
	if err := keys.GenerateVLESSSecret(secret); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		id, front string
		port      int
	}{{"vless", "naive", 2053}, {"vless-cdn", "", 2083}} {
		cfg.Tunnels = append(cfg.Tunnels, config.TunnelConfig{Tag: v.id, Transport: config.TransportVLESS, Backend: config.BackendDirect,
			Enabled: true, Domain: "ws.example.com", VLESS: &config.VLESSConfig{Front: v.front, CDN: true, TLS: true, Port: v.port, Path: "/test", SecretFile: secret}})
	}
	out := &printOutput{}
	if err := userAccessAction(cfg, out, "routes", u.Username); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Naive front  n.example.com:443", "Cloudflare configured  ws.example.com:2083"} {
		if out.count(s) != 2 {
			t.Fatalf("missing endpoint %s in %v", s, out.lines)
		}
	}
	for _, s := range []string{u.Password, u.SubToken, "://", "/test"} {
		if out.count(s) != 0 {
			t.Fatal("route inventory leaked credentials")
		}
	}
	u.ExpiresAt = "2000-01-01T00:00:00Z"
	out = &printOutput{}
	if err := showSubscriptionRoutes(cfg, u, out); err != nil || out.count("vless") != 0 {
		t.Fatal("expired routes exposed", err)
	}
}

func TestUserAccessMenu(t *testing.T) {
	a, _ := actions.Get(actions.SystemUsers)
	for _, key := range []string{"openvpn-setup", "openvpn-issue", "openvpn-revoke", "routes"} {
		seen, username := false, false
		for _, in := range a.Inputs {
			if in.Key == "action" {
				for _, opt := range in.Options {
					if opt.Value == key && strings.TrimSpace(opt.Label) != "" {
						seen = true
					}
				}
			}
			if in.Key == "username" {
				for _, v := range in.DependsOnValues {
					if v == key {
						username = true
					}
				}
			}
		}
		if !seen || (!username && key != "openvpn-setup") {
			t.Fatal("missing account action", key)
		}
	}
}

func TestOpenVPNStatusDoesNotRequireUser(t *testing.T) {
	a, _ := actions.Get(actions.SystemUsers)
	found := false
	for _, in := range a.Inputs {
		if in.Key == "action" {
			for _, opt := range in.Options {
				if opt.Value == "openvpn-status" && strings.TrimSpace(opt.Label) != "" {
					found = true
				}
			}
		}
		if in.Key == "username" {
			for _, v := range in.DependsOnValues {
				if v == "openvpn-status" {
					t.Fatal("status must work without users")
				}
			}
		}
	}
	if !found {
		t.Fatal("missing read-only OpenVPN status")
	}
}
