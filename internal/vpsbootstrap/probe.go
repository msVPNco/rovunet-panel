// Package vpsbootstrap is the read-only first gate of remote VPS onboarding.
// It deliberately does not install software, alter credentials or enroll a node.
package vpsbootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type ConfirmHost func(fingerprint string) (bool, error)
type Password func() (string, error)

type Result struct {
	Architecture string
	Fresh bool
	Systemd bool
	Tools bool
}

// Fixed command: never interpolate an address, password or user input.
// It emits only a bounded status record, never configuration or account data.
const probeCommand = "set -eu; test \"$(id -u)\" = 0; test \"$(uname -s)\" = Linux; uname -m; if test -e /etc/rovunet || test -L /etc/rovunet || test -e /etc/slipgate || test -L /etc/slipgate || test -e /usr/local/bin/rovunet || test -L /usr/local/bin/rovunet || test -e /usr/local/bin/slipgate || test -L /usr/local/bin/slipgate; then printf 'existing\\n'; else printf 'fresh\\n'; fi; if command -v systemctl >/dev/null 2>&1 && test -d /run/systemd/system; then printf 'systemd\\n'; else printf 'no-systemd\\n'; fi; if command -v python3 >/dev/null 2>&1 && (command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1); then printf 'tools\\n'; else printf 'no-tools\\n'; fi"

func endpoint(input string) (string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(input))
	if err != nil { return "", errors.New("enter an IP address without a port") }
	ip = ip.Unmap()
	if ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return "", errors.New("unsupported VPS address")
	}
	return net.JoinHostPort(ip.String(), "22"), nil
}

func Check(ctx context.Context, ip string, confirm ConfirmHost, password Password) (Result, error) {
	addr, err := endpoint(ip)
	if err != nil { return Result{}, err }
	return checkAddress(ctx, addr, confirm, password)
}

type limitedBuffer struct { buf bytes.Buffer }
func (b *limitedBuffer) String() string { return b.buf.String() }
func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > 512-b.buf.Len() { return 0, errors.New("probe output exceeds limit") }
	return b.buf.Write(p)
}

func parseProbe(raw string) (Result, error) {
	parts := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if len(parts) != 4 { return Result{}, errors.New("invalid VPS probe response") }
	var out Result
	switch parts[0] {
	case "x86_64": out.Architecture = "amd64"
	case "aarch64": out.Architecture = "arm64"
	default: return Result{}, errors.New("unsupported VPS architecture")
	}
	switch parts[1] {
	case "fresh": out.Fresh = true
	case "existing":
	default: return Result{}, errors.New("invalid VPS state")
	}
	switch parts[2] {
	case "systemd": out.Systemd = true
	case "no-systemd":
	default: return Result{}, errors.New("invalid init state")
	}
	switch parts[3] {
	case "tools": out.Tools = true
	case "no-tools":
	default: return Result{}, errors.New("invalid dependency state")
	}
	return out, nil
}

func checkAddress(ctx context.Context, addr string, confirm ConfirmHost, password Password) (Result, error) {
	if confirm == nil || password == nil { return Result{}, errors.New("interactive host verification and password required") }
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: 8*time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil { return Result{}, errors.New("cannot reach VPS SSH on port 22") }
	defer raw.Close()
	stop := context.AfterFunc(ctx, func(){ _ = raw.Close() })
	defer stop()
	_ = raw.SetDeadline(time.Now().Add(3*time.Minute))
	verified := false
	var pinned string
	asked := false
	conf := &ssh.ClientConfig{
		User: "root",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			if verified { if fp != pinned { return errors.New("host identity changed") }; return nil }
			ok, e := confirm(fp)
			if e != nil || !ok { return errors.New("host identity not confirmed") }
			verified = true
			pinned = fp
			return nil
		},
		Auth: []ssh.AuthMethod{ssh.PasswordCallback(func() (string, error) {
			if !verified || asked { return "", errors.New("password authentication not permitted") }
			asked = true
			value, e := password()
			if e != nil || len(value) == 0 || len(value) > 4096 {
				return "", errors.New("password input cancelled or invalid")
			}
			return value, nil
		})},
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, conf)
	if err != nil { return Result{}, errors.New("SSH verification or root authentication failed") }
	client := ssh.NewClient(conn, chans, reqs)
	defer client.Close()
	if !verified || !asked { return Result{}, errors.New("expected verified password authentication") }
	_ = raw.SetDeadline(time.Now().Add(15*time.Second))
	session, err := client.NewSession()
	if err != nil { return Result{}, errors.New("cannot open read-only VPS probe") }
	defer session.Close()
	var out limitedBuffer
	session.Stdout = &out
	// ssh errors and remote output are not forwarded to the operator.
	if err := session.Run(probeCommand); err != nil {
		return Result{}, errors.New("VPS probe failed (root Linux SSH access required)")
	}
	return parseProbe(out.String())
}

func (r Result) Ready() bool {
	return r.Fresh && r.Systemd && r.Tools && (r.Architecture == "amd64" || r.Architecture == "arm64")
}

func (r Result) Summary() string {
	return fmt.Sprintf("architecture=%s fresh=%t systemd=%t tools=%t", r.Architecture, r.Fresh, r.Systemd, r.Tools)
}
