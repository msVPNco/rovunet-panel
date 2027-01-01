package handlers

import (
	"errors"
	"fmt"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/coreinstall"
	"github.com/msVPNco/rovunet-panel/internal/coreplan"
	"github.com/msVPNco/rovunet-panel/internal/protocols"
)

var trustCompleteSpecs = []completeCoreSpec{
	{"managed-trusttunnel", "trusttunnel", []int{38444, 38445, 38446}},
	{"managed-trusttunnel-quic", "trusttunnel-quic", []int{39444, 39445, 39446}},
}

func trustEligible(u config.UserConfig) bool {
	return u.AllowsRoute("trusttunnel", protocols.Ordinary, time.Now())
}

// installTrustTunnel is used only after the installer receives explicit
// approval for both public listeners.
func installTrustTunnel(cfg *config.Config, out actions.OutputWriter) error {
	if err := coreinstall.DownloadTrustRuntime(); err != nil {
		return err
	}
	if err := coreinstall.EnableAutomaticTrustSetup(); err != nil {
		return err
	}
	return EnsureAdmittedTrustSetup(cfg, out)
}

func productionTrustSetupOps(out actions.OutputWriter) completeSetupOps {
	return completeSetupOps{
		list: coreinstall.List, install: coreinstall.InstallForUsers,
		portFree: coreinstall.PortFree, backup: setupBackup,
		cert: func(domain string) (string, string, bool) {
			crt, key, found := waitCaddyCert(out, domain, 90*time.Second)
			if !found || validSetupCertificate(crt, key, domain) != nil {
				return "", "", false
			}
			return crt, key, true
		},
		trustReady: coreinstall.TrustAutomaticReady,
	}
}

// EnsureAdmittedTrustSetup is also used by explicit enable and later eligible
// account creation. Share the complete-setup lock; no implicit opt-in.
func EnsureAdmittedTrustSetup(cfg *config.Config, out actions.OutputWriter) error {
	if ready, err := coreinstall.TrustAutomaticReady(); err != nil || !ready {
		return err
	}
	return withCompleteSetupLock(cfg, func() error {
		if err := coreinstall.RepairMissingProfiles(cfg.Users); err != nil {
			return err
		}
		err := ensureTrustSetupWith(cfg, out, productionTrustSetupOps(out))
		return errors.Join(err, WriteSubscriptions(cfg, out))
	})
}

// Both modes are additive. Never adopt, replace or restart an administrator's
// existing protocol choice; the per-core installer owns rollback and firewall
// admission. Missing setup prerequisites are reported without replacing any
// existing account/credential or subscription token.
func ensureTrustSetupWith(cfg *config.Config, out actions.OutputWriter, ops completeSetupOps) error {
	if ops.trustReady == nil {
		return nil
	}
	eligible := false
	for _, u := range cfg.Users {
		if trustEligible(u) {
			eligible = true
			break
		}
	}
	if !eligible {
		return nil
	}
	ready, err := ops.trustReady()
	if err != nil {
		return fmt.Errorf("TrustTunnel automatic setup pending: %w", err)
	}
	if !ready {
		return nil
	}
	list, err := ops.list()
	if err != nil {
		return err
	}
	existing, names := map[string]bool{}, map[string]bool{}
	for _, m := range list {
		existing[m.Protocol], names[m.Name] = true, true
	}
	var missing []completeCoreSpec
	for _, spec := range trustCompleteSpecs {
		if !existing[spec.protocol] {
			missing = append(missing, spec)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	domain := naiveDomain(cfg)
	if domain == "" {
		return fmt.Errorf("TrustTunnel pending: a valid NaiveProxy TLS domain is required")
	}
	crt, key, ok := ops.cert(domain)
	if !ok || !coreplan.TrustTLSPath(crt) || !coreplan.TrustTLSPath(key) {
		return fmt.Errorf("TrustTunnel pending: a valid and safely located TLS certificate/key is required")
	}
	backedUp, changed := false, false
	var problems []error
	for _, spec := range missing {
		if names[spec.name] {
			problems = append(problems, fmt.Errorf("%s: existing core name has another protocol", spec.name))
			continue
		}
		o := coreplan.Options{Protocol: spec.protocol, Host: domain, SNI: domain, Cert: crt, Key: key}
		for _, port := range spec.ports {
			if ops.portFree(port, coreinstall.Proto(spec.protocol)) == nil {
				o.Port = port
				break
			}
		}
		if o.Port == 0 {
			problems = append(problems, fmt.Errorf("%s: all candidate ports occupied", spec.protocol))
			continue
		}
		if !backedUp {
			path, err := ops.backup(cfg)
			if err != nil {
				problems = append(problems, fmt.Errorf("TrustTunnel stopped before installation: %w", err))
				break
			}
			out.Info("Validated pre-TrustTunnel backup: " + path)
			backedUp = true
		}
		for _, warning := range coreplan.Warnings(spec.protocol) {
			out.Warning(warning)
		}
		out.Info(fmt.Sprintf("Automatic setup: installing %s on %d/%s", spec.protocol, o.Port, coreinstall.Proto(spec.protocol)))
		if _, err := ops.install(spec.name, o, cfg.Users); err != nil {
			problems = append(problems, fmt.Errorf("%s pending: %w", spec.protocol, err))
			continue
		}
		changed = true
	}
	if changed {
		// Immediately refresh both aliases for all existing eligible users.
		// WriteSubscriptions stages atomic generation and retains existing tokens.
		if err := WriteSubscriptions(cfg, out); err != nil {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}
