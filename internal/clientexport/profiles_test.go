package clientexport

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/msVPNco/rovunet-panel/internal/clientcfg"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/coreinstall"
	"github.com/msVPNco/rovunet-panel/internal/coreplan"
)

func TestAccountPolicyAndEnabledStateApplyToEveryExportFormat(t *testing.T) {
	cfg := &config.Config{PublicAddress: "192.0.2.1", Backends: config.DefaultBackends()}
	tunnels := []config.TunnelConfig{
		{Tag: "soar", Enabled: true, Transport: config.TransportSoar, Backend: config.BackendDirect, Domain: "r.example.test", Soar: &config.SoarConfig{PublicKey: strings.Repeat("ab", 32)}},
		{Tag: "ssh", Enabled: true, Transport: config.TransportSSH, Backend: config.BackendSSH},
		{Tag: "disabled", Transport: config.TransportSSH, Backend: config.BackendSSH},
	}
	for _, format := range []string{"auto", "rovunet", "legacy"} {
		for _, tc := range []struct {
			user config.UserConfig
			want int
		}{
			{config.UserConfig{Username: "alice", Password: "fixture"}, 2},
			{config.UserConfig{Username: "alice", Password: "fixture", ExpiresAt: "2099-01-01T00:00:00Z"}, 1},
			{config.UserConfig{Username: "alice", Password: "fixture", QuotaGB: 5}, 0},
		} {
			got, err := Build(cfg, tc.user, tunnels, Options{Format: format})
			if err != nil || len(got) != tc.want {
				t.Fatalf("format %s: profiles=%d want=%d err=%v", format, len(got), tc.want, err)
			}
		}
	}
}

func TestSupplementalDisplayNamesPreserveConnectionAndIdentity(t *testing.T) {
	old := coreinstall.Root
	coreinstall.Root = t.TempDir()
	t.Cleanup(func() { coreinstall.Root = old })
	u := config.UserConfig{Username: "private-owner", Password: "fixture"}
	wants := map[string]string{"anytls": "AnyTLS", "tuic": "TUIC", "mieru-tcp": "Mieru TCP", "mieru-udp": "Mieru UDP"}
	for protocol := range wants {
		o := coreplan.Options{Protocol: protocol, Host: "192.0.2.1", SNI: "example.test", Port: 33444, Cert: "cert", Key: "key"}
		st, err := coreplan.NewState()
		if err != nil {
			t.Fatal(err)
		}
		b, err := coreplan.GenerateFor(o, &st, []coreplan.Client{{Name: u.Username, Secret: u.Password}})
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(coreinstall.Root, "managed-"+protocol)
		if err := coreinstall.WriteBundle(dir, o, b); err != nil {
			t.Fatal(err)
		}
		for file, value := range map[string]any{"options.json": o, "state.json": st} {
			data, _ := json.Marshal(value)
			if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Rename(filepath.Join(dir, "clients", "device-001."+b.Extension), filepath.Join(dir, "clients", u.Username+"."+b.Extension)); err != nil {
			t.Fatal(err)
		}
	}
	for _, platform := range []string{"android", "windows"} {
		feed, err := Build(&config.Config{PublicAddress: "192.0.2.1"}, u, nil, Options{Client: platform, CompatibleSubscription: true})
		if err != nil || len(feed) != 4 {
			t.Fatalf("feed count=%d err=%v", len(feed), err)
		}
		for _, p := range feed {
			a, err := url.Parse(p.Link)
			if err != nil {
				t.Fatal(err)
			}
			b, err := url.Parse(p.Standard)
			if err != nil {
				t.Fatal(err)
			}
			if p.ID != "managed-"+p.Protocol || a.Fragment != wants[p.Protocol] {
				t.Fatalf("identity/display mismatch: %s %s", p.ID, a.Fragment)
			}
			a.Fragment, b.Fragment = "", ""
			if a.String() != b.String() {
				t.Fatal("display rename changed connection parameters")
			}
		}
	}
}

func TestReleasedClientCapabilitiesAndAccountPolicy(t *testing.T) {
	old := coreinstall.Root
	coreinstall.Root = t.TempDir()
	t.Cleanup(func() { coreinstall.Root = old })
	u := config.UserConfig{Username: "alice", Password: "fixture"}
	for _, protocol := range []string{"amneziawg", "ss2022", "ss2022-aes128", "ss-aead-chacha20", "trojan", "vlessenc"} {
		o := coreplan.Options{Protocol: protocol, Host: "192.0.2.1", SNI: "example.test", Port: 28444, Cert: "cert", Key: "key", Subnet: "10.203.72.0/24", Egress: "eth0"}
		st, err := coreplan.NewState()
		if err != nil {
			t.Fatal(err)
		}
		b, err := coreplan.GenerateFor(o, &st, []coreplan.Client{{Name: u.Username, Secret: u.Password}})
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(coreinstall.Root, protocol)
		if err := coreinstall.WriteBundle(dir, o, b); err != nil {
			t.Fatal(err)
		}
		for file, value := range map[string]any{"options.json": o, "state.json": st} {
			data, _ := json.Marshal(value)
			if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Rename(filepath.Join(dir, "clients", "device-001."+b.Extension), filepath.Join(dir, "clients", u.Username+"."+b.Extension)); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{PublicAddress: "192.0.2.1", Backends: config.DefaultBackends()}
	for _, tc := range []struct {
		platform    string
		quota, want int
	}{{"android", 0, 6}, {"windows", 0, 6}, {"android", 1, 0}, {"windows", 1, 0}} {
		u.QuotaGB = tc.quota
		got, err := Build(cfg, u, nil, Options{Client: tc.platform, StatsWorking: func(string) bool { return true }})
		if err != nil || len(got) != tc.want {
			t.Fatalf("platform=%s quota=%d profiles=%d want=%d err=%v", tc.platform, tc.quota, len(got), tc.want, err)
		}
		if tc.quota == 0 && tc.platform == "windows" {
			for _, p := range got {
				if coreplan.IsShadowsocks(p.Protocol) && !strings.HasPrefix(p.Link, "ss://") {
					t.Fatal("Windows Shadowsocks export used an incompatible native envelope")
				}
			}
		}
		if tc.quota == 0 && tc.platform == "android" {
			for _, p := range got {
				if !strings.HasPrefix(p.Link, "rovunet://") {
					t.Fatal("CLI native export changed")
				}
			}
			feed, err := Build(cfg, u, nil, Options{Client: "android", CompatibleSubscription: true})
			if err != nil || len(feed) != 6 {
				t.Fatal("compatible subscription generation failed")
			}
			for _, p := range feed {
				if p.Protocol == "amneziawg" && !strings.HasPrefix(p.Link, "wireguard://") || coreplan.IsShadowsocks(p.Protocol) && !strings.HasPrefix(p.Link, "ss://") {
					t.Fatal("unsafe older-client encoding")
				}
				if coreplan.IsShadowsocks(p.Protocol) {
					standard, err := url.Parse(p.Standard)
					if err != nil {
						t.Fatal(err)
					}
					exported, err := url.Parse(p.Link)
					if err != nil {
						t.Fatal(err)
					}
					standard.Fragment, exported.Fragment = "", ""
					if p.ID != p.Protocol || standard.String() != exported.String() {
						t.Fatal("compatible export changed Shadowsocks identity or credentials")
					}
				}
			}
		}
	}
}

func TestRetiredSlipstreamBothBackendsNeverExport(t *testing.T) {
	old := coreinstall.Root
	coreinstall.Root = t.TempDir()
	t.Cleanup(func() { coreinstall.Root = old })
	cfg := &config.Config{PublicAddress: "192.0.2.1", Backends: config.DefaultBackends()}
	u := config.UserConfig{Username: "alice", Password: "fixture"}
	tunnels := []config.TunnelConfig{
		{Tag: "custom-socks", Enabled: true, Transport: config.TransportSlipstream, Backend: config.BackendSOCKS, Domain: "s.example.test"},
		{Tag: "custom-ssh", Enabled: true, Transport: config.TransportSlipstream, Backend: config.BackendSSH, Domain: "ss.example.test"},
		{Tag: "keep-ssh", Enabled: true, Transport: config.TransportSSH, Backend: config.BackendSSH},
	}
	for _, format := range []string{"auto", "rovunet", "veyra", "legacy", "standard"} {
		for _, client := range []string{"android", "windows"} {
			set := tunnels
			if format == "standard" {
				// SSH has no lossless standard URI. A retired-only set still
				// must be skipped without attempting generation.
				set = tunnels[:2]
			}
			profiles, err := Build(cfg, u, set, Options{Format: format, Client: client, All: true, CompatibleSubscription: true})
			if err != nil {
				t.Fatal(err)
			}
			if format == "standard" {
				if len(profiles) != 0 { t.Fatal("retired transport exported") }
			} else if len(profiles) != 1 || profiles[0].ID != "keep-ssh" {
				t.Fatal("retired transport exported or unrelated profile lost")
			}
		}
	}
	for _, tunnel := range tunnels[:2] {
		if link, err := clientcfg.GeneratePortableURI(&tunnel, cfg.GetBackend(tunnel.Backend), cfg, clientcfg.URIOptions{Username:u.Username,Password:u.Password}, "rovunet"); err == nil || link != "" {
			t.Fatal("direct share exported retired transport")
		}
	}
}
