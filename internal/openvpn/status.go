package openvpn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const EnginePath = "/usr/sbin/openvpn"
const managedUnit = "rovunet-openvpn-preview.service"

// Verify the server material used by the engine without opening the CA
// signing key. Clients pin both the issuer and the exact server common name.
func (s Store) serverExpiry(now time.Time) (time.Time, error) {
	var zero time.Time
	raw, err := s.read("ca.pem")
	if err != nil {
		return zero, err
	}
	ca, err := singleCertificate(raw)
	if err != nil || !ca.IsCA || ca.CheckSignatureFrom(ca) != nil {
		return zero, errors.New("invalid OpenVPN CA")
	}
	cert, err := s.read("server.pem")
	if err != nil {
		return zero, err
	}
	leaf, err := singleCertificate(cert)
	if err != nil || leaf.IsCA || leaf.Subject.CommonName != serverName ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		return zero, errors.New("invalid OpenVPN server identity")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil ||
		!now.Before(leaf.NotAfter) || !now.Before(ca.NotAfter) {
		return zero, errors.New("OpenVPN server certificate is untrusted or outside its validity period")
	}
	key, err := s.read("server.key")
	if err != nil {
		return zero, err
	}
	if _, err = tls.X509KeyPair(cert, key); err != nil {
		return zero, errors.New("OpenVPN server certificate and key do not match")
	}
	control, err := s.read("tls-crypt.key")
	if err != nil {
		return zero, err
	}
	if _, err = inlineControlKey(control); err != nil {
		return zero, err
	}
	if ca.NotAfter.Before(leaf.NotAfter) {
		return ca.NotAfter, nil
	}
	return leaf.NotAfter, nil
}

// LocalStatus performs no network probes and never starts or enables a unit.
func (s Store) LocalStatus(ctx context.Context) []string {
	var lines []string
	ep, err := s.Endpoint()
	switch {
	case os.IsNotExist(err):
		if _, statErr := os.Lstat(s.Dir); os.IsNotExist(statErr) {
			lines = append(lines, "OpenVPN is not initialized. See Users > OpenVPN TCP preview > initialize.")
		} else {
			lines = append(lines, "OpenVPN state exists but the endpoint is missing. Check the private backup.")
		}
	case err != nil:
		lines = append(lines, "OpenVPN endpoint is invalid or inaccessible. Check ownership and permissions.")
	default:
		lines = append(lines, fmt.Sprintf("Configured OpenVPN endpoint: %s, TCP %d", ep.Host, ep.Port))
		if expiry, err := s.serverExpiry(time.Now()); err != nil {
			lines = append(lines, "Server credential check failed. Review the certificate, issuer, keys and file permissions.")
		} else {
			lines = append(lines, "Server credentials valid until "+expiry.UTC().Format(time.RFC3339))
		}
	}
	engine, tun := "missing or not executable", "missing"
	if info, e := os.Stat(EnginePath); e == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
		engine = "installed"
	}
	if info, e := os.Stat("/dev/net/tun"); e == nil && info.Mode()&os.ModeCharDevice != 0 {
		tun = "device present"
	}
	lines = append(lines, "OpenVPN executable: "+engine, "TUN: "+tun)
	child, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(child, "systemctl", "is-active", managedUnit)
	cmd.WaitDelay = 250 * time.Millisecond
	output, _ := cmd.Output()
	state := strings.TrimSpace(string(output))
	switch state {
	case "active", "inactive", "activating", "deactivating", "reloading", "failed":
	default:
		state = "unknown"
	}
	lines = append(lines, managedUnit+": "+state)
	units := exec.CommandContext(child, "systemctl", "list-units", "--no-pager", "--no-legend", "--plain", "--all", "rovunet-openvpn-internet@*.service")
	units.WaitDelay = 250 * time.Millisecond
	if output, err := units.Output(); err == nil {
		count := 0
		for _, line := range strings.Split(string(output), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 4 && strings.HasPrefix(fields[0], "rovunet-openvpn-internet@") && strings.HasSuffix(fields[0], ".service") {
				lines = append(lines, fields[0]+": "+fields[2])
				count++
			}
		}
		if count == 0 {
			lines = append(lines, "OpenVPN IPv4 internet service: not loaded")
		}
	} else {
		lines = append(lines, "OpenVPN IPv4 internet service: unknown")
	}
	return append(lines, "Local checks only. Test a client separately for connectivity and routing.")
}
