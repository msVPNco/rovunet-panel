package handlers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/clientcfg"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/geocountry"
	"github.com/msVPNco/rovunet-panel/internal/openvpn"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
)

func userAccessAction(cfg *config.Config, out actions.OutputWriter, action, name string) error {
	if action == "openvpn-status" {
		store := openvpn.Store{Dir: openvpn.StateDir, Config: cfg.Path()}
		for _, line := range store.LocalStatus(context.Background()) {
			out.Info(line)
		}
		return nil
	}
	if action == "openvpn-setup" {
		store := openvpn.Store{Dir: openvpn.StateDir, Config: cfg.Path()}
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
	s := openvpn.Store{Dir: openvpn.StateDir, Config: cfg.Path()}
	switch action {
	case "openvpn-revoke":
		if err := s.Revoke(name); err != nil {
			return err
		}
		out.Success("Revoked the private profile. Managed sessions are rechecked every two seconds.")
		return nil
	case "openvpn-issue":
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
		path, err := s.Issue(name)
		if err != nil {
			return err
		}
		out.Success("Private OpenVPN profile (90 days): " + path)
		out.Warning("Transfer a copy securely. Keep the original in place. Check the managed service before use.")
		return nil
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
	if openvpn.VerifyPanelClient(cfg.Path(), u.AccountID+u.PeriodID) == nil {
		out.Info("OpenVPN preview eligible: separate private .ovpn, not part of the subscription.")
	} else {
		out.Info("OpenVPN unavailable: requires an unrestricted local account with a current account and period ID.")
	}
	return nil
}
