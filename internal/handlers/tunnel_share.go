package handlers

import (
	"fmt"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/clientcfg"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
)

func handleTunnelShare(ctx *actions.Context) error {
	cfg := ctx.Config.(*config.Config)
	tag := ctx.GetArg("tag")

	if tag == "" {
		return actions.NewError(actions.TunnelShare, "tunnel tag is required", nil)
	}

	tunnel := cfg.GetTunnel(tag)
	if tunnel == nil {
		return actions.NewErrorWithHint(actions.TunnelShare, "tunnel not found",
			"Run 'rovunet tunnel status' to see available tunnels", nil)
	}

	if tunnel.Transport == config.TransportSlipstream {
		return actions.NewError(actions.TunnelShare, "Slipstream client exports are retired", nil)
	}

	// Direct-backend Soar has no login: one config serves everyone
	if tunnel.Transport == config.TransportSoar && tunnel.Backend == config.BackendDirect {
		// No login needed, but the app groups configs by user: print one per
		// user so each lands in that user's group (see printSoarLinks).
		for _, u := range soarRecipients(cfg) {
			uri, err := clientcfg.GeneratePortableURI(tunnel, nil, cfg, clientcfg.URIOptions{Username: u.Username, Password: u.Password}, "rovunet")
			if err != nil {
				return actions.NewError(actions.TunnelShare, "failed to generate URI", err)
			}
			if u.Username != "" {
				ctx.Output.Print("# " + u.Username)
			}
			ctx.Output.Print(uri)
		}
		if tunnel.Soar != nil {
			ctx.Output.Info(fmt.Sprintf("Other Soar clients: zone %s, server key %s", tunnel.Domain, tunnel.Soar.PublicKey))
		}
		return nil
	}

	// VLESS: one UUID per user, plus a standard vless:// link
	if tunnel.Transport == config.TransportVLESS {
		return handleVLESSShare(ctx, cfg, tunnel)
	}

	backend := cfg.GetBackend(tunnel.Backend)
	if backend == nil {
		return actions.NewError(actions.TunnelShare, "backend not found", nil)
	}
	ensureServerAddress(cfg, ctx.Output, []config.TunnelConfig{*tunnel})

	opts := clientcfg.URIOptions{}

	// For DNSTT transport, ask which client mode
	if tunnel.Transport == config.TransportDNSTT {
		opts.ClientMode = ctx.GetArg("mode")
		if opts.ClientMode == "" {
			var err error
			opts.ClientMode, err = prompt.Select("Client mode", actions.ClientModeOptions)
			if err != nil {
				return err
			}
		}
	}

	// Ask which user's credentials to embed
	if len(cfg.Users) > 0 {
		userOpts := make([]actions.SelectOption, 0, len(cfg.Users)+1)
		userOpts = append(userOpts, actions.SelectOption{Value: "", Label: "No credentials"})
		for _, u := range cfg.Users {
			userOpts = append(userOpts, actions.SelectOption{Value: u.Username, Label: u.Username})
		}
		username, err := prompt.Select("User", userOpts)
		if err != nil {
			return err
		}
		if user := cfg.GetUser(username); user != nil {
			opts.Username = user.Username
			opts.Password = user.Password
		}
	}

	uri, err := clientcfg.GeneratePortableURI(tunnel, backend, cfg, opts, "rovunet")
	if err != nil {
		return actions.NewError(actions.TunnelShare, "failed to generate URI", err)
	}

	ctx.Output.Print(uri)
	return nil
}
