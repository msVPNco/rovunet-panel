package handlers

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/binary"
	"github.com/msVPNco/rovunet-panel/internal/certs"
	"github.com/msVPNco/rovunet-panel/internal/clientcfg"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/coreinstall"
	"github.com/msVPNco/rovunet-panel/internal/coreplan"
	"github.com/msVPNco/rovunet-panel/internal/dnsrouter"
	"github.com/msVPNco/rovunet-panel/internal/keys"
	"github.com/msVPNco/rovunet-panel/internal/network"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
	"github.com/msVPNco/rovunet-panel/internal/protocols"
	"github.com/msVPNco/rovunet-panel/internal/proxy"
	"github.com/msVPNco/rovunet-panel/internal/service"
	"github.com/msVPNco/rovunet-panel/internal/setup"
	"github.com/msVPNco/rovunet-panel/internal/system"
	"github.com/msVPNco/rovunet-panel/internal/transport"
	"github.com/msVPNco/rovunet-panel/internal/warp"
	"golang.org/x/term"
)

func handleSystemInstall(ctx *actions.Context) error {
	out := ctx.Output
	if cfg, ok := ctx.Config.(*config.Config); ok && (cfg.SubscriptionV2 || requiresCoherent(cfg)) {
		return errors.New("coordinated accounting installation: stop-and-reviewed upgrade or recovery is required before replacing writers")
	}

	if runtime.GOOS != "linux" {
		return actions.NewError(actions.SystemInstall, "rovunet only supports Linux servers", nil)
	}

	// Offline mode: use local binaries instead of downloading
	if binDir := ctx.GetArg("bin-dir"); binDir != "" {
		binary.OfflineDir = binDir
		out.Info(fmt.Sprintf("Offline mode: using binaries from %s", binDir))
	}

	// ── Step 1: Select transports ──────────────────────────────────
	// A profile answers the whole question list up front: which transports,
	// which backends, which hostnames and every transport setting. The
	// manual profile (and the historical --custom flag) keeps the old
	// one-question-per-value wizard.
	plan, err := collectPlan(ctx, out)
	if errors.Is(err, setup.ErrCancelled) {
		out.Info("Setup cancelled; nothing was changed.")
		return nil
	}
	if err != nil {
		return err
	}
	if plan != nil && ctx.GetArg("print-plan") == "true" {
		printPlanRecords(plan, out)
		return nil
	}

	complete := false
	transports := completeTransports()
	switch {
	case plan != nil && plan.Profile == setup.ProfileFull:
		complete = true
		out.Print("")
		out.Info("Complete setup: both DNS backends and all 15 protocol cores (28 Android / 28 Windows profiles for an unrestricted account)")
	case plan != nil:
		transports = plan.TransportList()
		out.Print("")
		out.Info(fmt.Sprintf("%s: %d tunnels", plan.Profile.Title(), plan.TunnelCount()))
	default:
		out.Print("")
		out.Print("  Which transports do you want to install?")
		transports, err = prompt.MultiSelect("Transports", actions.InstallTransportOptions)
		if err != nil {
			return err
		}
	}
	if plan != nil {
		if err := preflightDNS(ctx, plan, out); errors.Is(err, setup.ErrCancelled) {
			out.Info("Setup cancelled; nothing was changed.")
			return nil
		} else if err != nil {
			return err
		}
	}
	installTrust := false
	if complete && binary.OfflineDir == "" && ctx.GetArg("yes") != "true" && term.IsTerminal(int(os.Stdin.Fd())) {
		if _, err := os.Lstat(config.DefaultConfigFile); os.IsNotExist(err) {
			installTrust, err = prompt.Confirm("Enable TrustTunnel HTTP/2 and HTTP/3? Confirm that the host firewall isolates their outbound traffic")
			if err != nil {
				return err
			}
		}
	}

	// Xray cores are not tunnels: they are installed after the users exist,
	// so every user gets a configuration on them (see installCores).
	var cores []string
	tunnels := transports[:0]
	for _, t := range transports {
		if strings.HasPrefix(t, "xray-") {
			cores = append(cores, strings.TrimPrefix(t, "xray-"))
		} else {
			tunnels = append(tunnels, t)
		}
	}
	transports = tunnels
	if plan != nil {
		cores = append([]string(nil), plan.Cores...)
	}
	if len(transports) == 0 && len(cores) == 0 {
		return actions.NewError(actions.SystemInstall, "no transports selected", nil)
	}

	// ── Check for existing dnstm installation ─────────────────────
	if _, err := offerDnstmCleanup(out, actions.SystemInstall); err != nil {
		return err
	}

	// ── Step 2: Create system user and directories ─────────────────
	out.Info("Creating system user 'rovunet'...")
	if err := system.EnsureUser(); err != nil {
		return actions.NewError(actions.SystemInstall, "failed to create system user", err)
	}

	for _, dir := range []string{config.DefaultConfigDir, config.DefaultTunnelDir} {
		if err := system.EnsureDir(dir, "root"); err != nil {
			return actions.NewError(actions.SystemInstall, fmt.Sprintf("failed to create %s", dir), err)
		}
	}

	// ── Step 3: Install binaries ───────────────────────────────────
	if binary.OfflineDir != "" {
		out.Info("Installing binaries from local directory...")
	} else {
		out.Info("Downloading binaries...")
	}
	directSOCKS := false
	for _, t := range transports {
		bin, ok := config.TransportBinaries[t]
		if !ok {
			continue
		}
		out.Info(fmt.Sprintf("  Downloading %s...", bin))
		if err := binary.EnsureInstalled(bin); err != nil {
			return actions.NewError(actions.SystemInstall, fmt.Sprintf("failed to download %s", bin), err)
		}
		if err := binary.UpdateInstalled(bin); err != nil {
			return actions.NewError(actions.SystemInstall, fmt.Sprintf("failed to prepare reviewed %s; recovery binary retained", bin), err)
		}
		out.Success(fmt.Sprintf("  %s (%s/%s)", bin, runtime.GOOS, runtime.GOARCH))
	}

	// Direct SOCKS5 transport needs external listen
	for _, t := range transports {
		if t == config.TransportSOCKS {
			directSOCKS = true
		}
	}

	// ── Step 4: Configure firewall ─────────────────────────────────
	out.Info("Configuring firewall...")
	needsDNS := false
	needsHTTPS := false
	needsSSHPort := false
	needsSOCKSPort := false
	for _, t := range transports {
		switch t {
		case config.TransportDNSTT, config.TransportSlipstream, config.TransportVayDNS, config.TransportSoar:
			needsDNS = true
		case config.TransportNaive:
			needsHTTPS = true
		case config.TransportSSH:
			needsSSHPort = true
		case config.TransportSOCKS:
			needsSOCKSPort = true
		}
	}
	if needsDNS {
		if err := network.AllowPort(53, "udp"); err != nil {
			out.Warning("Failed to open port 53/udp: " + err.Error())
		}
		if err := network.AllowPort(53, "tcp"); err != nil {
			out.Warning("Failed to open port 53/tcp: " + err.Error())
		}
		// Free port 53 from systemd-resolved stub listener
		if err := network.DisableResolvedStub(); err != nil {
			out.Warning("Failed to disable systemd-resolved stub: " + err.Error())
		}
	}
	if needsHTTPS {
		if err := network.AllowPort(80, "tcp"); err != nil {
			out.Warning("Failed to open port 80/tcp: " + err.Error())
		}
		if err := network.AllowPort(443, "tcp"); err != nil {
			out.Warning("Failed to open port 443/tcp: " + err.Error())
		}
	}
	if needsSSHPort {
		sshPort := 22
		if c, e := config.Load(); e == nil {
			if b := c.GetBackend(config.BackendSSH); b != nil {
				if _, p, e2 := net.SplitHostPort(b.Address); e2 == nil {
					if v, e3 := strconv.Atoi(p); e3 == nil {
						sshPort = v
					}
				}
			}
		}
		if err := network.AllowPort(sshPort, "tcp"); err != nil {
			out.Warning(fmt.Sprintf("Failed to open port %d/tcp: %s", sshPort, err.Error()))
		}
	}
	if needsSOCKSPort {
		if err := network.AllowPort(1080, "tcp"); err != nil {
			out.Warning("Failed to open port 1080/tcp: " + err.Error())
		}
	}
	if (needsDNS || needsHTTPS || needsSSHPort || needsSOCKSPort) && !network.HostFirewallActive() {
		out.Info("No host firewall detected. If your VPS has an external firewall (cloud security groups, provider firewall), open the required ports there.")
	}
	// Load existing config or create defaults for fresh install
	cfg, err := config.Load()
	if err != nil {
		cfg = config.Default()
		if err := cfg.Save(); err != nil {
			return actions.NewError(actions.SystemInstall, "failed to write config", err)
		}
	}

	out.Print("")
	out.Success("Dependencies installed!")
	if complete && len(cfg.Users) > 0 && !completeBaseTunnels(cfg) {
		path, err := setupBackup(cfg)
		if err != nil {
			return actions.NewError(actions.SystemInstall, "Cannot back up existing installation before completing tunnels", err)
		}
		out.Info("Validated pre-install backup: " + path)
	}

	// ── Step 5: Set up tunnels ─────────────────────────────────────
	var allTunnels []config.TunnelConfig
	setupSOCKS := false

	// Check if any selected transport needs a backend prompt (Soar dials
	// destinations itself, so it has none)
	needsBackend := false
	for _, t := range transports {
		if t != config.TransportSSH && t != config.TransportSOCKS && t != config.TransportStunTLS && t != config.TransportSoar && t != config.TransportVLESS {
			needsBackend = true
			break
		}
	}

	backend := ""
	var backends []string
	if needsBackend {
		out.Print("")
		out.Print("  ── Tunnel Setup ────────────────────────────────────")
		out.Print("")

		var err error
		backend = "both"
		if !complete && plan == nil {
			backend, err = prompt.Select("Backend", actions.BackendOptions)
			if err != nil {
				return err
			}
		}
		backends = []string{backend}
		if backend == "both" {
			backends = []string{config.BackendSOCKS, config.BackendSSH}
		}
	}

	// Walk through each installed transport
	knownParent := "" // reuse parent domain from the first tunnel for subsequent hints
	for tIdx, selectedTransport := range transports {
		displayName := selectedTransport
		if selectedTransport == config.TransportDNSTT {
			displayName = "dnstt/noizdns"
		}

		out.Print("")
		out.Print(fmt.Sprintf("  ── %s ──", displayName))

		// Running install again on a configured server keeps what is there:
		// a second tunnel of the same kind would clash on its domain or port.
		// A row left behind by an interrupted install has no settings and no
		// service, so it is dropped here instead of blocking the retry.
		if existing := tunnelTagsOf(cfg, selectedTransport); len(existing) > 0 {
			kept := make([]string, 0, len(existing))
			for _, tag := range existing {
				if t := cfg.GetTunnel(tag); t != nil && incompleteTunnel(t) {
					out.Warning(fmt.Sprintf("%q was left unfinished by an interrupted install; creating it again", tag))
					cfg.RemoveTunnel(tag)
					continue
				}
				kept = append(kept, tag)
			}
			existing = kept
		}
		if existing := tunnelTagsOf(cfg, selectedTransport); len(existing) > 0 {
			out.Info(fmt.Sprintf("Already installed (%s), kept as is; add another with 'rovunet tunnel add'", strings.Join(existing, ", ")))
			if knownParent == "" {
				if t := cfg.GetTunnel(existing[0]); t != nil && t.Domain != "" {
					knownParent = baseDomain(t.Domain)
				}
			}
			if !complete || len(missingCompleteBackends(cfg, selectedTransport)) == 0 {
				continue
			}
		}

		// Direct transports (SSH, SOCKS5, StunTLS) have no domain and an implicit backend
		if selectedTransport == config.TransportSSH || selectedTransport == config.TransportSOCKS || selectedTransport == config.TransportStunTLS {
			implicitBackend := config.BackendSSH
			if selectedTransport == config.TransportSOCKS {
				implicitBackend = config.BackendSOCKS
			}

			tag := cfg.UniqueTag(selectedTransport)
			tunnel := config.TunnelConfig{
				Tag:       tag,
				Transport: selectedTransport,
				Backend:   implicitBackend,
				Enabled:   true,
			}

			// StunTLS needs a TLS certificate and listen port
			if selectedTransport == config.TransportStunTLS {
				tunnelDir := config.TunnelDir(tag)
				if err := os.MkdirAll(tunnelDir, 0750); err != nil {
					return actions.NewError(actions.SystemInstall, "failed to create tunnel dir", err)
				}
				certPath := filepath.Join(tunnelDir, "cert.pem")
				keyPath := filepath.Join(tunnelDir, "key.pem")
				out.Info("Generating self-signed TLS certificate...")
				if err := certs.GenerateSelfSigned(certPath, keyPath, tag); err != nil {
					return actions.NewError(actions.SystemInstall, "cert generation failed", err)
				}
				// Default to 8443 if NaiveProxy is also selected (it uses 443)
				defaultPort := "443"
				for _, t := range transports {
					if t == config.TransportNaive {
						defaultPort = "8443"
						break
					}
				}
				tlsPort := 443
				if plan != nil {
					// The plan defaults to the same collision-free choice.
					if plan.StunTLSPort > 0 {
						tlsPort = plan.StunTLSPort
					} else if n, e := fmt.Sscanf(defaultPort, "%d", &tlsPort); n != 1 || e != nil {
						tlsPort = 443
					}
				} else {
					portStr, err := prompt.String("TLS listen port", defaultPort)
					if err != nil {
						return err
					}
					if n, e := fmt.Sscanf(portStr, "%d", &tlsPort); n != 1 || e != nil {
						tlsPort = 443
					}
				}
				tunnel.StunTLS = &config.StunTLSConfig{
					Cert: certPath,
					Key:  keyPath,
					Port: tlsPort,
				}
				_ = network.AllowPort(tlsPort, "tcp")
			}

			if err := cfg.ValidateNewTunnel(&tunnel); err != nil {
				out.Warning(fmt.Sprintf("Skip %s: %v", tag, err))
			} else {
				cfg.AddTunnel(tunnel)
				allTunnels = append(allTunnels, tunnel)
				if selectedTransport == config.TransportSOCKS {
					setupSOCKS = true
				}
				out.Success(fmt.Sprintf("Tunnel %q added", tag))
			}
			continue
		}

		// VLESS gets a standalone endpoint when no NaiveProxy front is created.
		if selectedTransport == config.TransportVLESS {
			hint, def := "cdn.example.com", ""
			if knownParent != "" {
				hint, def = "cdn."+knownParent, "cdn."+knownParent
			}
			if containsTransport(transports, config.TransportNaive) {
				out.Info("VLESS will use the NaiveProxy hostname when both tunnels are created. Check the final DNS plan for the required records.")
			} else {
				out.Info("The hostname needs an A record to this server, proxied by Cloudflare (orange cloud)")
			}
			domain := plan.DomainForTransport(config.TransportVLESS)
			if plan == nil {
				domain, err = prompt.String(fmt.Sprintf("Domain for VLESS (e.g. %s)", hint), def)
				if err != nil {
					return err
				}
			}
			if domain == "" {
				out.Warning("Skipping VLESS (no domain)")
				continue
			}
			tag := cfg.UniqueTag("vless")
			tunnel := config.TunnelConfig{
				Tag:       tag,
				Transport: config.TransportVLESS,
				Backend:   config.BackendDirect,
				Domain:    domain,
				Enabled:   true,
			}
			if err := cfg.ValidateNewTunnel(&tunnel); err != nil {
				out.Warning(fmt.Sprintf("Skip %s: %v", tag, err))
				continue
			}
			tunnelDir := config.TunnelDir(tag)
			if err := os.MkdirAll(tunnelDir, 0750); err != nil {
				return actions.NewError(actions.SystemInstall, "failed to create tunnel dir", err)
			}
			v, err := setupVLESS(ctx, cfg, tunnelDir, domain, true)
			if err != nil {
				_ = os.RemoveAll(tunnelDir)
				out.Warning(fmt.Sprintf("Skip %s: %v", tag, err))
				continue
			}
			tunnel.VLESS = v
			cfg.AddTunnel(tunnel)
			allTunnels = append(allTunnels, tunnel)
			_ = network.AllowPort(v.Port, "tcp")
			if knownParent == "" {
				knownParent = baseDomain(domain)
			}
			out.Success(fmt.Sprintf("Tunnel %q added (port %d, path %s)", tag, v.Port, v.Path))
			continue
		}

		// Ask for domain — reuse the parent domain from a previous tunnel if available
		var domainHint, domainDefault string
		switch {
		case selectedTransport == config.TransportNaive && knownParent != "":
			domainHint = knownParent
			domainDefault = knownParent
		case selectedTransport == config.TransportNaive:
			domainHint = "example.com"
		case selectedTransport == config.TransportSlipstream && knownParent != "":
			domainHint = "s." + knownParent
			domainDefault = "s." + knownParent
		case selectedTransport == config.TransportSlipstream:
			domainHint = "s.example.com"
		case selectedTransport == config.TransportVayDNS && knownParent != "":
			domainHint = "v." + knownParent
			domainDefault = "v." + knownParent
		case selectedTransport == config.TransportVayDNS:
			domainHint = "v.example.com"
		case selectedTransport == config.TransportSoar && knownParent != "":
			domainHint = "r." + knownParent
			domainDefault = "r." + knownParent
		case selectedTransport == config.TransportSoar:
			domainHint = "r.example.com"
		case selectedTransport == config.TransportDNSTT && knownParent != "":
			domainHint = "t." + knownParent
			domainDefault = "t." + knownParent
		default:
			domainHint = "t.example.com"
		}
		if complete && knownParent != "" {
			missing := missingCompleteBackends(cfg, selectedTransport)
			if len(missing) == 1 && missing[0] == config.BackendSSH {
				prefix := map[string]string{config.TransportDNSTT: "ts", config.TransportSlipstream: "ss", config.TransportVayDNS: "vs", config.TransportSoar: "rs"}[selectedTransport]
				if prefix != "" {
					domainHint, domainDefault = prefix+"."+knownParent, prefix+"."+knownParent
				}
			}
			for _, existing := range cfg.Tunnels {
				if domainDefault != "" && strings.EqualFold(existing.Domain, domainDefault) {
					domainDefault = strings.SplitN(domainDefault, ".", 2)[0] + "-new." + knownParent
					domainHint = domainDefault
				}
			}
		}
		domain := ""
		if plan != nil {
			domain = plan.DomainForTransport(selectedTransport)
		} else {
			domain, err = prompt.String(fmt.Sprintf("Domain for %s (e.g. %s)", displayName, domainHint), domainDefault)
			if err != nil {
				return err
			}
		}
		if domain == "" {
			out.Warning(fmt.Sprintf("Skipping %s (no domain)", displayName))
			continue
		}
		if knownParent == "" {
			knownParent = baseDomain(domain)
		}

		// Ask for MTU for DNS tunnels
		mtu := config.DefaultMTU
		if plan != nil {
			mtu = plan.MTU
		} else if selectedTransport == config.TransportDNSTT || selectedTransport == config.TransportVayDNS {
			mtuStr, err := prompt.String("MTU", fmt.Sprintf("%d", config.DefaultMTU))
			if err != nil {
				return err
			}
			if n, e := fmt.Sscanf(mtuStr, "%d", &mtu); n != 1 || e != nil {
				mtu = config.DefaultMTU
			}
		}

		var sharedNaive *config.NaiveConfig
		var sharedDNSTTKey string // reuse same keypair for both backends
		var sharedRecordType string

		if plan != nil {
			sharedRecordType = plan.RecordType
		} else if selectedTransport == config.TransportVayDNS {
			rtOpts := make([]actions.SelectOption, len(config.ValidVayDNSRecordTypes))
			for i, rt := range config.ValidVayDNSRecordTypes {
				label := rt
				if i == 0 {
					label = rt + " (default)"
				}
				rtOpts[i] = actions.SelectOption{Value: rt, Label: label}
			}
			var err error
			sharedRecordType, err = prompt.Select("DNS record type", rtOpts)
			if err != nil {
				return err
			}
		}

		// Soar has its own backends: direct (no login) and/or SSH (per-user logins)
		soarAllowPorts := ""
		tunnelBackends := backends
		if plan != nil {
			if planned := plan.BackendsFor(selectedTransport); len(planned) > 0 {
				tunnelBackends = planned
			}
		}
		if selectedTransport == config.TransportSoar {
			if plan != nil {
				soarAllowPorts = plan.SoarAllowPorts
			} else {
				soarBackend := "both"
				if !complete {
					var err error
					soarBackend, err = prompt.Select("Backend", actions.SoarBackendOptions)
					if err != nil {
						return err
					}
				}
				tunnelBackends = []string{soarBackend}
				if soarBackend == "both" {
					tunnelBackends = []string{config.BackendDirect, config.BackendSSH}
				}
				if tunnelBackends[0] == config.BackendDirect {
					soarAllowPorts, err = prompt.String(`Allowed destination ports (comma-separated, or "any")`, config.DefaultSoarAllowPorts)
					if err != nil {
						return err
					}
					if soarAllowPorts == config.DefaultSoarAllowPorts {
						soarAllowPorts = ""
					}
				}
			}
		}
		if complete {
			tunnelBackends = missingCompleteBackends(cfg, selectedTransport)
		}

		for bIdx, b := range tunnelBackends {
			// NaiveProxy is a single Caddy forward-proxy — one instance on :443
			// serves both SOCKS and SSH clients (client picks via CONNECT target).
			// Creating a second tunnel would EADDRINUSE-loop both services.
			if selectedTransport == config.TransportNaive && bIdx > 0 {
				break
			}
			tag := cfg.UniqueTag(selectedTransport)
			tunnelDomain := domain
			dual := selectedTransport == config.TransportDNSTT || selectedTransport == config.TransportSlipstream || selectedTransport == config.TransportVayDNS || selectedTransport == config.TransportSoar
			if (len(tunnelBackends) > 1 && selectedTransport != config.TransportNaive) || (complete && dual) {
				tag = cfg.UniqueTag(selectedTransport + "-" + b)
				// SSH backend needs its own subdomain (separate dnstt/slipstream instance)
				if b == config.BackendSSH && len(tunnelBackends) > 1 {
					parentDomain := baseDomain(domain)
					sshHint := "ts." + parentDomain
					if selectedTransport == config.TransportSlipstream {
						sshHint = "ss." + parentDomain
					} else if selectedTransport == config.TransportVayDNS {
						sshHint = "vs." + parentDomain
					} else if selectedTransport == config.TransportSoar {
						sshHint = "rs." + parentDomain
					}
					if plan != nil {
						tunnelDomain = plan.DomainFor(selectedTransport, config.BackendSSH)
					} else {
						sshDomain, err := prompt.String(fmt.Sprintf("Domain for %s", tag), sshHint)
						if err != nil {
							return err
						}
						tunnelDomain = sshDomain
					}
				}
			}

			tunnel := config.TunnelConfig{
				Tag:       tag,
				Transport: selectedTransport,
				Backend:   b,
				Domain:    tunnelDomain,
				Enabled:   true,
			}

			if tunnel.IsDNSTunnel() {
				tunnel.Port = cfg.NextAvailablePort()
				for _, existing := range allTunnels {
					if existing.Port == tunnel.Port {
						tunnel.Port++
					}
				}
			}

			if err := cfg.ValidateNewTunnel(&tunnel); err != nil {
				out.Warning(fmt.Sprintf("Skip %s: %v", tag, err))
				continue
			}

			tunnelDir := config.TunnelDir(tag)
			if err := os.MkdirAll(tunnelDir, 0750); err != nil {
				return actions.NewError(actions.SystemInstall, "failed to create tunnel dir", err)
			}

			switch selectedTransport {
			case config.TransportDNSTT:
				privKeyPath := filepath.Join(tunnelDir, "server.key")
				pubKeyPath := filepath.Join(tunnelDir, "server.pub")

				if sharedDNSTTKey == "" {
					out.Info(fmt.Sprintf("Generating Curve25519 keypair for %s...", tunnelDomain))
					pubKey, err := keys.GenerateDNSTTKeys(privKeyPath, pubKeyPath)
					if err != nil {
						return actions.NewError(actions.SystemInstall, "key generation failed", err)
					}
					sharedDNSTTKey = pubKey
					out.Success(fmt.Sprintf("Public key: %s", pubKey))
				} else {
					// Copy key files from the first tunnel
					srcDir := config.TunnelDir(allTunnels[len(allTunnels)-1].Tag)
					if err := copyFile(filepath.Join(srcDir, "server.key"), privKeyPath); err != nil {
						return actions.NewError(actions.SystemInstall, "failed to copy private key", err)
					}
					if err := copyFile(filepath.Join(srcDir, "server.pub"), pubKeyPath); err != nil {
						return actions.NewError(actions.SystemInstall, "failed to copy public key", err)
					}
				}
				tunnel.DNSTT = &config.DNSTTConfig{
					MTU:        mtu,
					PrivateKey: privKeyPath,
					PublicKey:  sharedDNSTTKey,
				}

			case config.TransportVayDNS:
				privKeyPath := filepath.Join(tunnelDir, "server.key")
				pubKeyPath := filepath.Join(tunnelDir, "server.pub")

				if sharedDNSTTKey == "" {
					out.Info(fmt.Sprintf("Generating Curve25519 keypair for %s...", tunnelDomain))
					pubKey, err := keys.GenerateDNSTTKeys(privKeyPath, pubKeyPath)
					if err != nil {
						return actions.NewError(actions.SystemInstall, "key generation failed", err)
					}
					sharedDNSTTKey = pubKey
					out.Success(fmt.Sprintf("Public key: %s", pubKey))
				} else {
					srcDir := config.TunnelDir(allTunnels[len(allTunnels)-1].Tag)
					if err := copyFile(filepath.Join(srcDir, "server.key"), privKeyPath); err != nil {
						return actions.NewError(actions.SystemInstall, "failed to copy private key", err)
					}
					if err := copyFile(filepath.Join(srcDir, "server.pub"), pubKeyPath); err != nil {
						return actions.NewError(actions.SystemInstall, "failed to copy public key", err)
					}
				}
				tunnel.VayDNS = &config.VayDNSConfig{
					MTU:        mtu,
					PrivateKey: privKeyPath,
					PublicKey:  sharedDNSTTKey,
					RecordType: sharedRecordType,
				}

			case config.TransportSlipstream:
				certPath := filepath.Join(tunnelDir, "cert.pem")
				keyPath := filepath.Join(tunnelDir, "key.pem")

				out.Info(fmt.Sprintf("Generating certificate for %s...", tunnelDomain))
				if err := certs.GenerateSelfSigned(certPath, keyPath, tunnelDomain); err != nil {
					return actions.NewError(actions.SystemInstall, "cert generation failed", err)
				}
				tunnel.Slipstream = &config.SlipstreamConfig{Cert: certPath, Key: keyPath}

			case config.TransportSoar:
				privKeyPath := filepath.Join(tunnelDir, "server.key")
				out.Info(fmt.Sprintf("Generating Ed25519 keypair for %s...", tunnelDomain))
				pubKey, err := keys.GenerateSoarKeys(privKeyPath, filepath.Join(tunnelDir, "server.pub"))
				if err != nil {
					return actions.NewError(actions.SystemInstall, "key generation failed", err)
				}
				tunnel.Soar = &config.SoarConfig{
					PrivateKey: privKeyPath,
					PublicKey:  pubKey,
					AllowPorts: soarAllowPorts,
				}
				out.Success(fmt.Sprintf("Public key: %s", pubKey))

			case config.TransportNaive:
				if bIdx == 0 {
					if plan != nil {
						sharedNaive = &config.NaiveConfig{Email: plan.NaiveEmail, DecoyURL: plan.DecoyURL, Port: 443}
					} else {
						email, err := prompt.String("Email (for Let's Encrypt)", "admin@"+domain)
						if err != nil {
							return err
						}
						decoyURL, err := prompt.String("Decoy URL", config.RandomDecoyURL())
						if err != nil {
							return err
						}
						sharedNaive = &config.NaiveConfig{Email: email, DecoyURL: decoyURL, Port: 443}
					}
				}
				tunnel.Naive = &config.NaiveConfig{
					Email:    sharedNaive.Email,
					DecoyURL: sharedNaive.DecoyURL,
					Port:     443,
				}
			}

			cfg.AddTunnel(tunnel)
			allTunnels = append(allTunnels, tunnel)

			if b == config.BackendSOCKS && selectedTransport != config.TransportNaive {
				setupSOCKS = true
			}

			_ = tIdx // used in loop
		}
	}

	if len(cfg.Tunnels) == 0 {
		if complete {
			return actions.NewError(actions.SystemInstall, "Complete setup pending: no tunnels were created", nil)
		}
		out.Warning("No tunnels created.")
		return nil
	}

	if len(allTunnels) > 0 && cfg.Route.Active == "" {
		cfg.Route.Active = allTunnels[0].Tag
		cfg.Route.Default = allTunnels[0].Tag
	}
	if err := cfg.Save(); err != nil {
		return actions.NewError(actions.SystemInstall, "failed to save config", err)
	}

	// Count DNS tunnels to decide routing mode
	dnsTunnelCount := 0
	for _, t := range allTunnels {
		if t.IsDNSTunnel() {
			dnsTunnelCount++
		}
	}

	// Auto-switch to multi mode when multiple DNS tunnels exist
	if dnsTunnelCount > 1 {
		cfg.Route.Mode = "multi"
		if err := cfg.Save(); err != nil {
			return actions.NewError(actions.SystemInstall, "failed to save config", err)
		}
	}

	// With NaiveProxy installed, serve VLESS through its Caddy: port 443, a
	// real Let's Encrypt certificate and the decoy site for probes, which is
	// faster than Cloudflare and harder to tell from an ordinary website.
	frontVLESSWithNaive(cfg, allTunnels, out)

	// The subscription service validates and publishes at ExecStartPre. Persist its
	// inputs before starting it so that it never has to mint IDs behind the installer.
	if mintIDs(cfg) {
		if err := cfg.Save(); err != nil {
			return err
		}
	}

	// Create and start systemd services
	for i := range allTunnels {
		// Preserve foreign listeners and require exact ownership for reuse.
		if allTunnels[i].IsDNSTunnel() && allTunnels[i].Port > 0 {
			if err := network.ServicePort(allTunnels[i].Port, "udp", service.TunnelServiceName(allTunnels[i].Tag)); err != nil {
				return err
			}
		}
		out.Info(fmt.Sprintf("Creating service for %q...", allTunnels[i].Tag))
		if err := transport.CreateService(&allTunnels[i], cfg); err != nil {
			markTunnelFailed(cfg, &allTunnels[i], out)
			return actions.NewError(actions.SystemInstall, fmt.Sprintf("failed to create service for %s", allTunnels[i].Tag), err)
		}
		out.Success(fmt.Sprintf("Tunnel %q started", allTunnels[i].Tag))
	}

	// Start DNS router to forward port 53 to internal tunnel ports.
	if dnsTunnelCount > 0 {
		if err := network.ServicePort(53, "udp", "rovunet-dnsrouter"); err != nil {
			return err
		}
		out.Info("Starting DNS router...")
		if err := dnsrouter.CreateRouterService(); err != nil {
			out.Warning("Failed to create DNS router service: " + err.Error())
		} else if err := dnsrouter.RestartRouterService(); err != nil {
			out.Warning("Failed to start DNS router: " + err.Error())
		} else {
			out.Success("DNS router started on 0.0.0.0:53")
		}
	}

	// ── Step 6b: WARP outbound (default off) ──────────────────────
	out.Print("")
	enableWarp := cfg.Warp.Enabled
	if !enableWarp && plan == nil {
		var err error
		enableWarp, err = prompt.Confirm("Enable WARP outbound (Cloudflare)?")
		if err != nil {
			return err
		}
	}
	if enableWarp {
		// warp.Setup is idempotent — every step either check-and-skips
		// (wg-tools, service users, account registration) or rewrites
		// the same content (wg0.conf, resolved drop-in, systemd unit).
		// Running it unconditionally when WARP is already enabled turns
		// `rovunet install` into a recovery path for bugs that ship
		// new setup steps in binary upgrades (e.g. the DNS resolver
		// override added in c219d39). Without this, a user on an
		// already-WARP'd box can't pick up new fixes without manually
		// running the individual setup steps.
		action := "Setting up"
		if cfg.Warp.Enabled {
			action = "Refreshing"
		}
		out.Info(fmt.Sprintf("%s Cloudflare WARP...", action))
		if err := warp.Setup(cfg, func(msg string) { out.Info(msg) }); err != nil {
			out.Warning("WARP setup failed: " + err.Error())
		} else if !cfg.Warp.Enabled {
			// First-time enable: start service + persist config
			if err := warp.Enable(); err != nil {
				out.Warning("Failed to start WARP: " + err.Error())
			} else {
				cfg.Warp.Enabled = true
				if err := cfg.Save(); err != nil {
					out.Warning("Failed to save config: " + err.Error())
				}
				out.Success("WARP enabled — tunnel user traffic routes through Cloudflare")
			}
		} else {
			out.Success("WARP configuration refreshed")
		}
	}

	// Route SOCKS proxy traffic through WARP when enabled
	if cfg.Warp.Enabled {
		proxy.RunAsUser = warp.SocksUser

		// Recreate NaiveProxy services so Caddy runs as the dedicated
		// WARP user instead of root.
		for i := range allTunnels {
			if allTunnels[i].Transport == config.TransportNaive {
				out.Info(fmt.Sprintf("Updating NaiveProxy %q for WARP routing...", allTunnels[i].Tag))
				if err := transport.CreateService(&allTunnels[i], cfg); err != nil {
					out.Warning(fmt.Sprintf("Failed to update %s: %s", allTunnels[i].Tag, err.Error()))
				}
			}
		}
	}

	// Refuse foreign listeners; restarting our known unit remains allowed.
	if setupSOCKS {
		if err := network.ServicePort(1080, "tcp", "rovunet-socks5"); err != nil {
			return err
		}
	}
	if setupSOCKS {
		if directSOCKS {
			// Direct SOCKS5 transport: listen on all interfaces
			if err := proxy.SetupSOCKSExternalWithUsers(cfg.Users); err != nil {
				out.Warning("Failed to setup SOCKS5 proxy: " + err.Error())
			}
		} else {
			if err := proxy.SetupSOCKSWithUsers(cfg.Users); err != nil {
				out.Warning("Failed to setup SOCKS5 proxy: " + err.Error())
			}
		}
	}

	ensureServerAddress(cfg, out, allTunnels)
	if complete {
		out.Info("Preparing reviewed protocol engines before account setup...")
		var protocols []string
		for _, spec := range completeCoreSpecs {
			protocols = append(protocols, spec.protocol)
		}
		if err := coreinstall.PrepareReviewedEngines(protocols); err != nil {
			return actions.NewError(actions.SystemInstall, "Protocol preparation is pending; existing accounts and files were retained. Resolve the error and retry installation", err)
		}
	}

	// ── Step 6: Create first user ──────────────────────────────────
	// Offer user creation when at least one tunnel needs credentials
	// (domain-based tunnels or direct transports with SSH backend like StunTLS).
	// Soar authenticates by server key alone.
	needsUser := false
	for _, t := range allTunnels {
		if (t.Domain != "" && t.Transport != config.TransportSoar) || t.Backend == config.BackendSSH {
			needsUser = true
			break
		}
	}

	fresh := map[string]bool{}
	createUser := false

	if plan != nil {
		// The plan already decided this, with the credentials collected
		// before the tunnels were created.
		createUser = plan.CreateUser && cfg.GetUser(plan.Username) == nil
	} else if needsUser && len(cfg.Users) == 0 {
		out.Print("")
		out.Print("  ── User Setup ──────────────────────────────────────")
		out.Print("")

		var err error
		createUser, err = prompt.ConfirmYes("Create a user now?")
		if err != nil {
			return err
		}
	}

	if createUser {
		if err := cfg.RefreshIfChanged(); err != nil {
			return err
		}
		username, password := "", ""
		if plan != nil {
			username, password = plan.Username, plan.Password
		} else {
			var err error
			username, err = askAvailableInstallUsername(cfg, out)
			if err != nil {
				return err
			}
			password, err = prompt.Password("Password (leave blank to generate)")
			if err != nil {
				return err
			}
			if password == "" {
				password = system.GeneratePassword(16)
				out.Info(fmt.Sprintf("Generated password: %s", password))
			} else if err := config.ValidatePassword(password); err != nil {
				return actions.NewError(actions.SystemInstall, err.Error(), nil)
			}
		}

		if cfg.GetUser(username) != nil {
			return fmt.Errorf("account %q already exists", username)
		}
		if err := system.AddNewSSHUser(username, password); err != nil {
			return actions.NewError(actions.SystemInstall, "failed to create user", err)
		}

		u := newUser(username, password, 0, 0, time.Now())
		if err := rememberNewPeriod(cfg, u); err != nil {
			return err
		}
		fresh[u.AccountID] = true
		cfg.AddUser(u)
		if err := cfg.Save(); err != nil {
			return actions.NewError(actions.SystemInstall, "failed to save config", err)
		}

		out.Success(fmt.Sprintf("User %q created (SSH + SOCKS)", username))

		// Update NaiveProxy tunnels with user credentials and restart
		for i := range allTunnels {
			if allTunnels[i].Transport == config.TransportNaive && allTunnels[i].Naive != nil {
				allTunnels[i].Naive.User = username
				allTunnels[i].Naive.Password = password
				cfg.UpdateTunnel(allTunnels[i])
			}
		}
		if err := cfg.Save(); err != nil {
			out.Warning("Failed to save config: " + err.Error())
		}

		// Recreate naive services with correct auth
		for i := range allTunnels {
			if allTunnels[i].Transport == config.TransportNaive {
				out.Info(fmt.Sprintf("Updating NaiveProxy %q with user credentials...", allTunnels[i].Tag))
				if err := transport.CreateService(&allTunnels[i], cfg); err != nil {
					out.Warning(fmt.Sprintf("Failed to update %s: %s", allTunnels[i].Tag, err.Error()))
				}
			}
		}
	}

	if complete && len(cfg.Users) == 0 {
		return actions.NewError(actions.SystemInstall, "Complete setup needs at least one account; create a user before completing setup", nil)
	}

	if setupSOCKS {
		var err error
		if directSOCKS {
			err = proxy.SetupSOCKSExternalWithUsers(cfg.Users)
		} else {
			err = proxy.SetupSOCKSWithUsers(cfg.Users)
		}
		if err != nil {
			return actions.NewError(actions.SystemInstall, "Account created; SOCKS setup is pending", err)
		}
	}
	var completeErr error
	if complete {
		completeErr = EnsureCompleteSetup(cfg, out)
	} else {
		installCores(cfg, out, cores)
	}
	if err := WriteSubscriptions(cfg, out); err != nil {
		return actions.NewError(actions.SystemInstall, "failed to finalize subscriptions", err)
	}
	if binary.OfflineDir == "" {
		if err := EnsureGeoTimer(cfg); err != nil {
			out.Warning("Automatic country detection is pending: " + err.Error())
		}
	}
	if installTrust {
		if err := installTrustTunnel(cfg, out); err != nil {
			out.Warning("TrustTunnel setup is pending: " + err.Error())
		}
	}

	if completeErr != nil {
		return actions.NewError(actions.SystemInstall, "Complete setup is pending; existing services and links were retained. Resolve the reported prerequisite and run 'rovunet complete-setup'", completeErr)
	}

	if err := finishInstallationAccounting(cfg, fresh); err != nil {
		return err
	}
	if err := automaticOpenVPN(cfg, out); err != nil {
		return err
	}

	// ── Step 7: Summary ────────────────────────────────────────────
	out.Print("")
	out.Print("  ══════════════════════════════════════════════════════")
	out.Print("    Installation Summary")
	out.Print("  ══════════════════════════════════════════════════════")
	out.Print("")
	out.Print(fmt.Sprintf("    Transports: %d installed", len(transports)))

	// The summary covers every tunnel on the server, including ones kept
	// from an earlier install, so the configs printed below are complete.
	summary := append([]config.TunnelConfig(nil), cfg.Tunnels...)
	for _, t := range summary {
		state := ""
		if !containsTag(allTunnels, t.Tag) {
			state = ", kept"
		}
		out.Print(fmt.Sprintf("    Tunnel    : %s (backend: %s%s)", t.Tag, t.Backend, state))
	}

	if len(allTunnels) > 0 && allTunnels[0].DNSTT != nil {
		out.Print(fmt.Sprintf("    Public Key: %s", allTunnels[0].DNSTT.PublicKey))
		out.Print(fmt.Sprintf("    MTU       : %d", allTunnels[0].DNSTT.MTU))
	} else if len(allTunnels) > 0 && allTunnels[0].VayDNS != nil {
		out.Print(fmt.Sprintf("    Public Key: %s", allTunnels[0].VayDNS.PublicKey))
		out.Print(fmt.Sprintf("    MTU       : %d", allTunnels[0].VayDNS.MTU))
	}

	// One Cloudflare card replaces the old per-tunnel record lines: the table,
	// the proxy rules and the same content saved for later.
	serverIP := ""
	if ip, public := clientcfg.ServerAddress(cfg); public {
		serverIP = ip
	}
	records := setup.RecordsFromConfig(cfg, serverIP)
	if len(records) > 0 {
		out.Print("")
		out.Print(setup.RenderDNSPlan(records))
		if reportPath, jsonPath, err := setup.WriteReports(records, serverIP, config.DefaultConfigDir); err != nil {
			out.Warning("DNS plan was not saved: " + err.Error())
		} else {
			out.Info("DNS plan saved: " + reportPath + " and " + jsonPath)
		}
	}
	out.Print("")

	// Show slipnet:// configs
	out.Print("    Client Configs:")
	out.Print("")
	printClientConfigs(cfg, out, summary)

	for i := range summary {
		if summary[i].VLESS != nil {
			printVLESSSetup(out, cfg, &summary[i])
		}
	}

	out.Print("  ══════════════════════════════════════════════════════")
	out.Print("")
	out.Print("  Next steps:")
	if len(records) > 0 {
		out.Print("    - Create the DNS records above using the proxy status shown for each record")
		out.Print("    - Show the current DNS plan: sudo rovunet dns-plan")
	}
	out.Print("    - Import the rovunet:// or standard vless:// config into Rovunet")
	out.Print("    - Add more tunnels: sudo rovunet tunnel add")
	out.Print("    - Add more users:   sudo rovunet users")
	out.Print("")

	return CompleteBootstrap()
}

// naiveURIVariant is one client-visible flavor of a server-side NaiveProxy
// tunnel. Naive is a single Caddy forward-proxy — it serves both SOCKS and
// SSH clients from one listen port — but the slipnet:// client needs one
// URI per backend type so it knows which local loopback port to CONNECT to.
type naiveURIVariant struct {
	backend string
	tag     string
}

// naiveAwareVariants returns the (backend, tag) pairs that should each
// produce a slipnet:// URI for the given tunnel. Naive tunnels emit two
// (socks + ssh); everything else emits one (the tunnel's own backend+tag).
func naiveAwareVariants(t *config.TunnelConfig) []naiveURIVariant {
	var out []naiveURIVariant
	for _, v := range clientcfg.Variants(t) {
		out = append(out, naiveURIVariant{backend: v.Backend, tag: v.Tag})
	}
	return out
}

// printClientConfigs prints every slipnet:// config of the given tunnels:
// one per user for tunnels with a login (one without credentials when there
// are no users), then the login-free Soar configs. It returns how many it
// printed.
func printClientConfigs(cfg *config.Config, out actions.OutputWriter, tunnels []config.TunnelConfig) int {
	ensureServerAddress(cfg, out, tunnels)
	printed := 0
	users := cfg.Users
	if len(users) == 0 {
		users = []config.UserConfig{{}}
	}
	for _, u := range users {
		printed += printStructuredProfiles(cfg, u, tunnels, out, true)
		printSubscriptionLink(cfg, u, out)
	}
	return printed
}

// printSoarLinks prints, for each direct-backend Soar tunnel, its SlipNet
// config and the zone and key other Soar clients (e.g. Lantern) need. Those
// tunnels have no login, so one config serves everyone; Soar+SSH configs
// carry a user's login and are printed per user like other SSH tunnels.
// It returns how many configs it printed.
func printSoarLinks(cfg *config.Config, out actions.OutputWriter, tunnels []config.TunnelConfig) int {
	printed := 0
	for i := range tunnels {
		t := &tunnels[i]
		if !t.Enabled || t.Transport != config.TransportSoar || t.Backend != config.BackendDirect || t.Soar == nil {
			continue
		}
		// The config needs no login, but the app groups configs by server
		// and user: one made without a user lands in a group of its own,
		// apart from everything else that user imported. With users, give
		// each one a copy in their own group, as 'users configs' does.
		for _, u := range soarRecipients(cfg) {
			label := "(no login)"
			if u.Username != "" {
				label = u.Username + ", no login needed"
			}
			out.Print(fmt.Sprintf("    [%s] %s", t.Tag, label))
			if uri, err := clientcfg.GeneratePortableURI(t, nil, cfg, clientcfg.URIOptions{Username: u.Username, Password: u.Password}, "rovunet"); err == nil {
				out.Print(fmt.Sprintf("    %s", uri))
				printed++
			}
		}
		out.Print(fmt.Sprintf("    Other Soar clients: zone %s, server key %s", t.Domain, t.Soar.PublicKey))
		out.Print("")
	}
	return printed
}

// soarRecipients is who a login-free Soar config is printed for: every user,
// or a single user-less copy when there are none.
func soarRecipients(cfg *config.Config) []config.UserConfig {
	if len(cfg.Users) == 0 {
		return []config.UserConfig{{}}
	}
	// A traffic-limited user is not given the shared, unmeasured Soar config.
	var out []config.UserConfig
	for _, u := range cfg.Users {
		if u.AllowsRoute("soar-direct", protocols.Ordinary, time.Now()) {
			out = append(out, u)
		}
	}
	return out
}

// baseDomain extracts the parent domain from a subdomain.
// e.g. "t.example.com" → "example.com"
func baseDomain(domain string) string {
	return config.ParentDomain(domain)
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0600)
}

// containsTransport reports whether the selected transports include t.
func containsTransport(transports []string, t string) bool {
	for _, x := range transports {
		if x == t {
			return true
		}
	}
	return false
}

// frontVLESSWithNaive puts every new VLESS tunnel behind the first NaiveProxy
// tunnel of this install.
func frontVLESSWithNaive(cfg *config.Config, tunnels []config.TunnelConfig, out actions.OutputWriter) {
	naive := ""
	for _, t := range tunnels {
		if t.Transport == config.TransportNaive && t.Naive != nil {
			naive = t.Tag
			break
		}
	}
	if naive == "" {
		return
	}
	for i := range tunnels {
		if s := tunnels[i].StunTLS; tunnels[i].Transport == config.TransportStunTLS && s != nil && s.Front == "" {
			s.Front = naive
			if s.Path == "" {
				s.Path = randomWSPath()
			}
			if ct := cfg.GetTunnel(tunnels[i].Tag); ct != nil && ct.StunTLS != nil {
				ct.StunTLS.Front, ct.StunTLS.Path = s.Front, s.Path
			}
			out.Info(fmt.Sprintf("StunTLS %q will be carried by NaiveProxy %q on port 443", tunnels[i].Tag, naive))
		}
		v := tunnels[i].VLESS
		if tunnels[i].Transport != config.TransportVLESS || v == nil || v.Front != "" {
			continue
		}
		v.Front = naive
		if ct := cfg.GetTunnel(tunnels[i].Tag); ct != nil && ct.VLESS != nil {
			ct.VLESS.Front = naive
		}
		out.Info(fmt.Sprintf("VLESS %q will be served by NaiveProxy %q on port 443", tunnels[i].Tag, naive))
	}
	if err := cfg.Save(); err != nil {
		out.Warning("Failed to save config: " + err.Error())
	}
}

// tunnelTagsOf lists the tags of existing tunnels using a transport.
func tunnelTagsOf(cfg *config.Config, transport string) []string {
	var tags []string
	for _, t := range cfg.Tunnels {
		if t.Transport == transport {
			tags = append(tags, t.Tag)
		}
	}
	return tags
}

// incompleteTunnel reports whether a stored tunnel is the leftover of an
// interrupted install: the row exists but the settings its transport needs
// were never written. Such a row has no service and no keys behind it, so
// keeping it only blocks the retry with a confusing "missing settings" error.
func incompleteTunnel(t *config.TunnelConfig) bool {
	switch t.Transport {
	case config.TransportNaive:
		return t.Naive == nil
	case config.TransportSlipstream:
		return t.Slipstream == nil
	case config.TransportVayDNS:
		return t.VayDNS == nil
	case config.TransportSoar:
		return t.Soar == nil
	case config.TransportStunTLS:
		return t.StunTLS == nil
	case config.TransportVLESS:
		return t.VLESS == nil
	}
	return false
}

func containsTag(tunnels []config.TunnelConfig, tag string) bool {
	for _, t := range tunnels {
		if t.Tag == tag {
			return true
		}
	}
	return false
}

// installCores sets up the Xray cores chosen in the install wizard, each
// serving every panel user, on the first free port of a few defaults. A core
// of a protocol that already exists (the installer run again) is kept as it is.
// XHTTP and Hysteria 2 need a TLS certificate: they use the one Caddy obtained
// for the NaïveProxy domain.
func installCores(cfg *config.Config, out actions.OutputWriter, protocols []string) {
	if len(protocols) == 0 {
		return
	}
	host, ok := clientcfg.ServerAddress(cfg)
	if !ok || host == "" {
		out.Warning("Xray cores skipped: the server's public address is unknown; set it with 'rovunet config address' and run 'rovunet core-install'")
		return
	}
	existing := map[string]bool{}
	if list, err := coreinstall.List(); err == nil {
		for _, c := range list {
			existing[c.Name] = true
			existing[c.Protocol] = true
		}
	}
	// A new REALITY core is installed together with a second one on another
	// port and with another site as its disguise (see the REALITY paragraph of
	// docs/en/xray-cores.md), so a user has two ways in if one site or port is
	// blocked on their network. Servers that already have a REALITY core are
	// not given one.
	jobs := coreJobs(protocols)
	firstReality, realityInstalled := "", false
	for _, job := range jobs {
		name, protocol := job.name, job.protocol
		for _, warning := range coreplan.Warnings(protocol) {
			out.Warning(warning)
		}
		ports := []int{9443, 2096, 8880}
		o := coreplan.Options{Protocol: protocol, Host: host}
		switch protocol {
		case "reality":
			if name == secondRealityCore {
				if !realityInstalled {
					continue // the first core was kept or failed: leave the server as it is
				}
				ports = []int{2087, 2053, 8443}
				h, err := coreplan.AutoRealityOther(&o, firstReality)
				if err != nil {
					out.Warning("Second REALITY core skipped: " + err.Error())
					continue
				}
				out.Info("Second REALITY disguise: " + h)
				break
			}
			// A random working site from the built-in bank, checked from
			// this server; Microsoft is the fallback if none can be checked.
			if host, err := coreplan.AutoReality(&o); err != nil {
				out.Warning("REALITY target: " + err.Error() + "; using www.microsoft.com")
				o.RealityTarget, o.SNI = "www.microsoft.com:443", "www.microsoft.com"
				firstReality = "www.microsoft.com"
			} else {
				out.Info("REALITY disguise: " + host)
				firstReality = host
			}
		case "wireguard":
			ports = []int{51820, 51821, 51822}
		case "ss2022-aes128":
			ports = []int{51820, 51821, 51822}
			o.DedicatedXray = true
		case "ss-aead-chacha20":
			ports = []int{33444, 33445, 33446}
			o.DedicatedXray = true
		case "amneziawg":
			ports = []int{51840, 51841, 51842}
		case "ss2022":
			ports = []int{28444, 28445, 28446}
		case "vlessenc":
			ports = []int{31444, 31445, 31446}
		case "xhttp", "hysteria2", "trojan":
			if protocol == "hysteria2" {
				o.HysteriaSalamander, o.HysteriaObfsConfigured = true, true
				ports = []int{8443, 4443, 2096}
			} else if protocol == "trojan" {
				ports = []int{30444, 30445, 30446}
			} else {
				ports = []int{2096, 2087, 8880}
			}
			if existing[name] || existing[protocol] {
				out.Info(fmt.Sprintf("Xray core %q already installed, kept", name))
				continue
			}
			domain := naiveDomain(cfg)
			if domain == "" {
				out.Warning(fmt.Sprintf("Xray core %q skipped: it needs the NaïveProxy domain and its certificate; install NaïveProxy first, then 'rovunet core-install'", name))
				continue
			}
			crt, key, found := waitCaddyCert(out, domain, 90*time.Second)
			if !found {
				out.Warning(fmt.Sprintf("Xray core %q skipped: no certificate for %s yet (check that its DNS record points here), then run 'rovunet core-install'", name, domain))
				continue
			}
			o.Host, o.SNI, o.Cert, o.Key = domain, domain, crt, key
		default:
			continue
		}
		if existing[name] || existing[protocol] {
			out.Info(fmt.Sprintf("Xray core %q already installed, kept", name))
			continue
		}
		for _, p := range ports {
			if coreinstall.PortFree(p, coreinstall.Proto(protocol)) == nil {
				o.Port = p
				break
			}
		}
		if o.Port == 0 {
			out.Warning(fmt.Sprintf("Xray core %q skipped: ports %v are all in use", name, ports))
			continue
		}
		out.Info(fmt.Sprintf("Installing Xray core %s (%s) on %d/%s...", name, coreProtocolName(protocol), o.Port, coreinstall.Proto(protocol)))
		dir, err := coreinstall.InstallForUsers(name, o, cfg.Users)
		switch {
		case dir == "" && err != nil:
			out.Warning(fmt.Sprintf("Xray core %q not installed: %v", name, err))
		case err != nil:
			out.Warning(err.Error())
		default:
			out.Success(fmt.Sprintf("Xray core %q running", name))
		}
		if name == "reality" && (dir != "") {
			realityInstalled = true
		}
	}
}

// coreJob is one Xray core the installer sets up: its name and protocol.
type coreJob struct{ name, protocol string }

// coreJobs lists the cores to install for the chosen protocols: each one, and a
// second core after REALITY.
func coreJobs(protocols []string) []coreJob {
	var jobs []coreJob
	for _, p := range protocols {
		name := p
		if p == "ss2022-aes128" || p == "ss-aead-chacha20" {
			name = "managed-" + p
		}
		jobs = append(jobs, coreJob{name, p})
		if p == "reality" {
			jobs = append(jobs, coreJob{secondRealityCore, p})
		}
	}
	return jobs
}

// secondRealityCore is the name of the second REALITY core a new install adds.
const secondRealityCore = "reality2"

// naiveDomain is the domain of the first enabled NaïveProxy tunnel, "" if none.
func naiveDomain(cfg *config.Config) string {
	for _, t := range cfg.Tunnels {
		if t.Transport == config.TransportNaive && t.Enabled && t.Domain != "" {
			return t.Domain
		}
	}
	return ""
}

// waitCaddyCert waits up to timeout for Caddy to obtain the certificate of
// domain (it does so in the background shortly after it starts).
func waitCaddyCert(out actions.OutputWriter, domain string, timeout time.Duration) (crt, key string, ok bool) {
	deadline := time.Now().Add(timeout)
	announced := false
	for {
		if crt, key, ok = certs.FindCaddy(domain); ok {
			return crt, key, true
		}
		if time.Now().After(deadline) {
			return "", "", false
		}
		if !announced {
			out.Info(fmt.Sprintf("Waiting for the certificate of %s (up to %s)...", domain, timeout))
			announced = true
		}
		time.Sleep(3 * time.Second)
	}
}
