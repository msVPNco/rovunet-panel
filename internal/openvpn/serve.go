package openvpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

// OpenVPN already checked the certificate chain and EKU. Compare the exact
// leaf to the currently issued copy. Record authorization BEFORE returning
// success to the engine so a very short issue/revoke cycle is not missed.
func Admit(configPath, leases, name, digest string) error {
	s := Store{Dir: filepath.Dir(leases), Config: configPath}
	fp := strings.ToLower(strings.ReplaceAll(digest, ":", ""))
	if !panelPrincipal.MatchString(fp) || !panelPrincipal.MatchString(name) ||
		!strings.HasPrefix(filepath.Base(leases), ".admitted-") || private(leases, true) != nil {
		return errPanelClientDenied
	}
	cfg, err := config.LoadFrom(configPath)
	if err != nil || !s.authorized(cfg, name, fp, time.Now()) || cfg.VerifyCurrentSnapshot() != nil {
		return errPanelClientDenied
	}
	return os.WriteFile(filepath.Join(leases, name+"."+fp), nil, 0600)
}

// Keep the entire set of credentials admitted during this engine's lifetime.
// If any authorization disappears, terminate the owned engine. A systemd
// restart creates a fresh set. Never signal unrelated system OpenVPN units.
func (s Store) checkLeases(leases string) error {
	entries, err := os.ReadDir(leases)
	if err != nil || len(entries) == 0 {
		return err
	}
	cfg, err := config.LoadFrom(s.Config)
	if err != nil {
		return errPanelClientDenied
	}
	for _, entry := range entries {
		name, fp, ok := strings.Cut(entry.Name(), ".")
		if !ok || !s.authorized(cfg, name, fp, time.Now()) {
			return errPanelClientDenied
		}
	}
	return cfg.VerifyCurrentSnapshot()
}

var commandPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

func (s Store) Serve(ctx context.Context, engine, panel string, log io.Writer) error {
	return s.serve(ctx, engine, panel, log, false)
}

func (s Store) serve(ctx context.Context, engine, panel string, log io.Writer, internet bool) error {
	ep, err := s.Endpoint()
	if err != nil {
		return err
	}
	// OpenVPN parses the verification command as a separate argument vector.
	for _, p := range []string{panel, s.Config, s.Dir} {
		if !commandPath.MatchString(p) {
			return errors.New("unsafe OpenVPN verifier path")
		}
	}
	if _, err = s.serverExpiry(time.Now()); err != nil {
		return err
	}
	leases, err := os.MkdirTemp(s.Dir, ".admitted-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(leases)
	hook := fmt.Sprintf("%s openvpn-verify-client --config %s --leases %s", panel, s.Config, leases)
	dev := "tun"
	if internet {
		dev = internetDevice
	}
	cmd := exec.Command(engine,
		"--dev", dev, "--topology", "subnet", "--server", "10.77.0.0", "255.255.255.0",
		"--proto", "tcp-server", "--port", strconv.Itoa(int(ep.Port)),
		"--ca", "ca.pem", "--cert", "server.pem", "--key", "server.key", "--dh", "none",
		"--tls-crypt", "tls-crypt.key", "--remote-cert-tls", "client", "--verify-client-cert", "require",
		"--tls-version-min", "1.2", "--allow-compression", "no", "--disable-dco",
		"--data-ciphers", "AES-256-GCM:AES-128-GCM", "--keepalive", "10", "60",
		"--script-security", "2", "--x509-track", "CN", "--tls-verify", hook)
	if internet {
		cmd.Args = append(cmd.Args, "--dev-type", "tun", "--push", "redirect-gateway def1", "--push", "dhcp-option DNS 1.1.1.1", "--push", "dhcp-option DNS 1.0.0.1")
	}
	cmd.Dir = s.Dir
	cmd.Stderr, cmd.Stdout = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err = cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { defer close(done); done <- cmd.Wait() }()
	defer func() { _ = cmd.Process.Kill(); <-done }()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			if err == nil {
				return errors.New("OpenVPN exited unexpectedly")
			}
			return err
		case <-tick.C:
			// A blocked configuration lock must not keep an old session alive.
			checked := make(chan error, 1)
			go func() { checked <- s.checkLeases(leases) }()
			select {
			case err := <-checked:
				if err != nil {
					return errors.New("OpenVPN authorization changed or unavailable; stopping managed sessions")
				}
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
				return errors.New("OpenVPN authorization check timed out")
			}
		}
	}
}
