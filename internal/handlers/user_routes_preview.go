package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/access"
	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/clientcfg"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/geocountry"
	"github.com/msVPNco/rovunet-panel/internal/openvpn"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
)

func userAccessAction(cfg *config.Config, out actions.OutputWriter, action, name string) error {
	if action == "openvpn-status" {
		store := openvpn.Store{Dir: openVPNDir, Config: cfg.Path()}
		for _, line := range store.LocalStatus(context.Background()) {
			out.Info(line)
		}
		return nil
	}
	if action == "openvpn-setup" {
		store := openvpn.Store{Dir: openVPNDir, Config: cfg.Path()}
		if ep, err := store.Endpoint(); err == nil {
			out.Info(fmt.Sprintf("Already initialized for %s on TCP %d. Check service health separately.", ep.Host, ep.Port))
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		host, err := prompt.String("OpenVPN DNS-only host or IP", "")
		if err != nil {
			return err
		}
		value, err := prompt.String("TCP port", "1194")
		if err != nil {
			return err
		}
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return errors.New("invalid OpenVPN TCP port")
		}
		ok, err := prompt.Confirm("Create private credentials only? No service, firewall or routes will be changed")
		if err != nil || !ok {
			return err
		}
		if err = store.Init(openvpn.Endpoint{Host: host, Port: uint16(port)}); err != nil {
			return err
		}
		out.Success("OpenVPN initialized. Review 10.77.0.0/24 and docs/fa/openvpn.md before starting the service.")
		return nil
	}
	if name == "" {
		opts := make([]actions.SelectOption, 0, len(cfg.Users))
		for _, u := range cfg.Users {
			opts = append(opts, actions.SelectOption{Value: u.Username, Label: u.Username + " (" + limitSummary(u) + ")"})
		}
		if len(opts) == 0 {
			return errors.New("no users configured")
		}
		selected, err := prompt.Select("Choose account", opts)
		if err != nil {
			return err
		}
		name = selected
	}
	if err := config.ValidateUsername(name); err != nil {
		return err
	}
	s := openvpn.Store{Dir: openVPNDir, Config: cfg.Path()}
	switch action {
	case "openvpn-revoke":
		if err := s.Revoke(name); err != nil {
			return err
		}
		out.Success("Revoked the private profile. Managed sessions are rechecked every two seconds.")
		return WriteSubscriptions(cfg, out)
	case "openvpn-issue", "openvpn-subscription":
		u := cfg.GetUser(name)
		if u == nil {
			return errors.New("user not found")
		}
		if _, reason := access.UnrestrictedLocal(cfg, u.AccountID, u.PeriodID); reason != "" {
			return errors.New("OpenVPN unavailable: " + reason)
		}
		enroll := action == "openvpn-subscription"
		if enroll {
			if cfg.Warp.Enabled {
				return errors.New("private app files require the root-run subscription front")
			}
			if SubscriptionURL(cfg, *u) == "" {
				return errors.New("configure the private HTTPS subscription first")
			}
			if s.SubscriptionLink(cfg, *u) != "" {
				return publishPrivateOpenVPN(cfg, out, s, name)
			}
		}
		if _, err := s.Endpoint(); os.IsNotExist(err) {
			return errors.New("initialize the preview first with 'rovunet openvpn init --host HOST --port 1194'; see docs/fa/openvpn.md")
		} else if err != nil {
			return err
		}
		if _, err := os.Lstat(filepath.Join(s.Dir, name+".ovpn")); err == nil {
			yes, err := prompt.Confirm("Replace the current .ovpn? This revokes its certificate and can restart all managed sessions")
			if err != nil || !yes {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if enroll {
			if _, err := s.IssueSubscription(name); err != nil {
				return err
			}
			return publishPrivateOpenVPN(cfg, out, s, name)
		}
		path, err := s.Issue(name)
		if err != nil {
			return err
		}
		out.Success("Private OpenVPN profile (90 days): " + path)
		out.Warning("Transfer a copy securely. Keep the original in place. Check the managed service before use.")
		return WriteSubscriptions(cfg, out)
	case "routes":
		user := cfg.GetUser(name)
		if user == nil {
			return errors.New("user not found")
		}
		return showSubscriptionRoutes(cfg, *user, out)
	}
	return errors.New("invalid account action")
}

func showSubscriptionRoutes(cfg *config.Config, u config.UserConfig, out actions.OutputWriter) error {
	if !rotationEligible(cfg, u) {
		out.Warning("No active local subscription preview. Check expiry, quota, metering, federation and holds.")
		return nil
	}
	country := geocountry.Current(cfg.Path(), cfg.ServerID, time.Now())
	out.Info(geocountry.Label(country, u.Username+" ("+limitSummary(u)+")"))
	if SubscriptionURL(cfg, u) == "" {
		out.Warning("Subscription URL unavailable. Showing a local preview only.")
	}
	for _, platform := range []struct{ name, client string }{{"Android", ""}, {"Windows / macOS", "windows"}} {
		items, err := feedItems(cfg, u, platform.client)
		if err != nil {
			return errors.New("cannot render a complete subscription preview; check the current feed and provisioning")
		}
		out.Print(fmt.Sprintf("%s (%d)", platform.name, len(items)))
		for _, item := range items {
			label := item.ID
			if tunnel := cfg.GetTunnel(item.ID); tunnel != nil && tunnel.Transport == config.TransportVLESS && tunnel.VLESS != nil {
				ep := clientcfg.VLESSEndpointFor(tunnel, cfg)
				path := "direct"
				switch {
				case ep.Fronted:
					path = "Naive front"
				case tunnel.VLESS.CDN:
					path = "Cloudflare configured"
					if !tunnel.VLESS.CloudflarePortOK() {
						path += " (unsupported proxy port)"
					}
				}
				label += fmt.Sprintf("  %s  %s:%d", path, ep.Host, ep.Port)
			}
			out.Print("  " + label)
		}
	}
	if _, reason := access.UnrestrictedLocal(cfg, u.AccountID, u.PeriodID); reason != "" {
		out.Info("OpenVPN unavailable: " + reason)
	} else if cfg.Warp.Enabled {
		out.Info("OpenVPN file eligible. Subscription delivery requires the root-run subscription front.")
	} else if (openvpn.Store{Dir: openVPNDir, Config: cfg.Path()}).SubscriptionLink(cfg, u) != "" {
		out.Info("OpenVPN enrolled in the private app feed. Check the service separately.")
	} else {
		out.Info("OpenVPN eligible. Choose openvpn-subscription to enroll or openvpn-issue for a standalone file.")
	}
	return nil
}

// Verify the actual committed entry without displaying the bearer URL or key.
func publishPrivateOpenVPN(cfg *config.Config, out actions.OutputWriter, s openvpn.Store, name string) error {
	if err := WriteSubscriptions(cfg, out); err != nil {
		return err
	}
	u := cfg.GetUser(name)
	if u == nil || !config.ValidSubscriptionToken(u.SubToken) {
		return errors.New("account changed during publication")
	}
	want := s.SubscriptionLink(cfg, *u)
	for _, suffix := range []string{".json", ".windows.json"} {
		path := filepath.Join(publicDir(), u.SubToken+suffix)
		data, e := os.ReadFile(path)
		info, statErr := os.Lstat(path)
		var feed subFeed
		found := false
		if e == nil && statErr == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && want != "" && json.Unmarshal(data, &feed) == nil {
			for _, item := range feed.Items {
				if item.ID == openvpn.SubscriptionID && item.Link == want {
					found = true
				}
			}
		}
		if !found {
			return errors.New("private app entry not confirmed; check both subscriptions and retry enrollment")
		}
	}
	out.Success("OpenVPN TCP enrolled. Refresh the existing Android or desktop subscription. Either URL grants access to the same client credential.")
	return nil
}
