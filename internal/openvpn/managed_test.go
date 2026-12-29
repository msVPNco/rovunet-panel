package openvpn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T, ep Endpoint) Store {
	t.Helper()
	s := Store{Dir: filepath.Join(t.TempDir(), "state"), Config: previewConfig(t, previewAccount())}
	if err := s.Init(ep); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestManagedCredentials(t *testing.T) {
	ep := Endpoint{"vpn.example.org", 1194}
	s := testStore(t, ep)
	if err := s.Init(ep); err == nil {
		t.Fatal("overwrote CA")
	}
	if got, err := s.Endpoint(); err != nil || got != ep {
		t.Fatal(got, err)
	}
	u := previewAccount()
	name := u.AccountID + u.PeriodID
	leases, err := os.MkdirTemp(s.Dir, ".admitted-")
	if err != nil {
		t.Fatal(err)
	}
	issue := func() string {
		t.Helper()
		path, err := s.Issue(u.Username)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(raw, []byte("remote vpn.example.org 1194\n")) || private(path, false) != nil {
			t.Fatal("invalid private profile", err)
		}
		_, rest, _ := bytes.Cut(raw, []byte("<cert>\n"))
		der, _, _ := bytes.Cut(rest, []byte("</cert>"))
		cert, err := singleCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("% X", sha256.Sum256(cert.Raw))
	}
	fp := strings.ReplaceAll(issue(), " ", ":")
	if Admit(s.Config, leases, name, fp) != nil || s.checkLeases(leases) != nil {
		t.Fatal("valid client rejected")
	}
	if Admit(s.Config, leases, name, "") == nil || Admit(s.Config, leases, name, strings.Repeat("a", 64)) == nil {
		t.Fatal("wrong leaf admitted")
	}
	limited := u
	limited.QuotaGB = 50
	blocked := Store{Dir: s.Dir, Config: previewConfig(t, limited)}
	if _, err = blocked.Issue(u.Username); err == nil || blocked.checkLeases(leases) == nil || Admit(blocked.Config, leases, name, fp) == nil {
		t.Fatal("quota bypass")
	}
	if (Store{Dir: s.Dir, Config: previewConfig(t)}).checkLeases(leases) == nil {
		t.Fatal("removed user retained")
	}
	if err := s.checkLeases(leases); err != nil {
		t.Fatal("failed issuance lost old file")
	}
	next := strings.ReplaceAll(issue(), " ", ":")
	if next == fp || s.checkLeases(leases) == nil || Admit(s.Config, leases, name, fp) == nil || Admit(s.Config, leases, name, next) != nil {
		t.Fatal("leaf rotation failed")
	}
	if s.Revoke("../ca") == nil || s.Revoke(u.Username) != nil || Admit(s.Config, leases, name, next) == nil {
		t.Fatal("revocation failed")
	}
	if err := os.Chmod(s.Dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Issue(u.Username); err == nil {
		t.Fatal("accepted exposed state")
	}
}

func TestManagedTUN(t *testing.T) {
	engine, panel := os.Getenv("ROVUNET_TEST_OPENVPN"), os.Getenv("ROVUNET_TEST_PANEL")
	if os.Getenv("ROVUNET_TEST_OPENVPN_TUN") != "1" || engine == "" || panel == "" {
		t.Skip("requires isolated OpenVPN namespace and panel binary")
	}
	listener, err := net.Listen("tcp4", "192.0.2.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ep := Endpoint{"192.0.2.1", uint16(listener.Addr().(*net.TCPAddr).Port)}
	listener.Close()
	s := testStore(t, ep)
	user := previewAccount().Username
	profile, err := s.Issue(user)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	clientFile := filepath.Join(t.TempDir(), "kept.ovpn")
	if err = os.WriteFile(clientFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	logFile := func() *os.File {
		f, err := os.CreateTemp(t.TempDir(), "log")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	serverLog, clientLog := logFile(), logFile()
	wait := func(log *os.File, needle string) {
		t.Helper()
		for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
			out, _ := os.ReadFile(log.Name())
			if strings.Contains(string(out), needle) {
				return
			}
			if time.Since(start) > 10*time.Second {
				a, _ := os.ReadFile(serverLog.Name())
				b, _ := os.ReadFile(clientLog.Name())
				t.Fatalf("missing %s; server %s client %s", needle, a, b)
			}
		}
	}
	start := func(log *os.File) <-chan error {
		finished := make(chan error, 1)
		go func() { finished <- s.Serve(ctx, engine, panel, log) }()
		wait(log, "Listening for incoming TCP connection")
		return finished
	}
	client := func() *exec.Cmd {
		c := exec.CommandContext(ctx, "ip", "netns", "exec", "openvpn-client", engine, "--config", clientFile, "--disable-dco", "--verb", "3")
		c.Stdout, c.Stderr = clientLog, clientLog
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	done := start(serverLog)
	c := client()
	wait(clientLog, "Initialization Sequence Completed")
	ping := func() error {
		return exec.CommandContext(ctx, "ip", "netns", "exec", "openvpn-client", "ping", "-n", "-c", "1", "-W", "1", "10.77.0.1").Run()
	}
	if err := ping(); err != nil {
		t.Fatal("TUN unavailable before revocation", err)
	}
	if err := s.Revoke(user); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "authorization changed") {
			t.Fatal("unexpected exit", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("session survived revocation")
	}
	if ping() == nil {
		t.Fatal("traffic survived revocation")
	}
	_ = c.Process.Kill()
	_ = c.Wait()
	serverLog, clientLog = logFile(), logFile()
	stopped := start(serverLog)
	c = client()
	wait(serverLog, "Failed running command (--tls-verify script): external program exited with error status: 1")
	wait(serverLog, "certificate verify failed")
	if ping() == nil {
		t.Fatal("traffic from a revoked profile after restart")
	}
	_ = c.Process.Kill()
	_ = c.Wait()
	cancel()
	<-stopped
	data, _ := os.ReadFile(clientLog.Name())
	if bytes.Contains(data, []byte("Initialization Sequence Completed")) {
		t.Fatal("revoked client reconnected")
	}
}
