package openvpn

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenVPNEngineCertificates(t *testing.T) {
	engine := os.Getenv("ROVUNET_TEST_OPENVPN")
	if engine == "" {
		t.Skip("set ROVUNET_TEST_OPENVPN to the OpenVPN 2.6 executable")
	}
	version, err := exec.Command(engine, "--version").Output()
	if err != nil || !strings.HasPrefix(string(version), "OpenVPN 2.6.") {
		t.Fatalf("expected OpenVPN 2.6 for this fixture: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := NewAuthority(now.Add(-3*time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	foreignCA, err := NewAuthority(now.Add(-3*time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.IssueServer("rovunet-test-server", now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	issue := func(authority *Authority, name string, starts, expires time.Time) Identity {
		t.Helper()
		id, err := authority.IssueClient(name, starts, expires)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	valid := issue(ca, "test-valid", now.Add(-time.Hour), now.Add(time.Hour))
	revoked := issue(ca, "test-revoked", now.Add(-time.Hour), now.Add(time.Hour))
	expired := issue(ca, "test-expired", now.Add(-time.Hour), now.Add(-time.Minute))
	foreign := issue(foreignCA, "test-foreign", now.Add(-time.Hour), now.Add(time.Hour))
	crl, err := ca.RevocationList(1, now.Add(-time.Minute), now.Add(time.Hour), []*x509.Certificate{revoked.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		client Identity
		want   string
	}{
		{"valid", valid, ""},
		{"revoked", revoked, "certificate revoked"},
		{"expired", expired, "certificate has expired"},
		{"foreign-ca", foreign, "unable to get local issuer certificate"},
		{"server-cert-as-client", server, "unsupported certificate purpose"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runEngineCase(t, engine, ca.CertificatePEM(), server, tc.client, crl, tc.want)
		})
	}
}

func runEngineCase(t *testing.T, engine string, caPEM []byte, server, client Identity, crl []byte, want string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("ca.pem", caPEM)
	write("server.pem", server.CertPEM)
	write("server-key.pem", server.KeyPEM)
	write("client.pem", client.CertPEM)
	write("client-key.pem", client.KeyPEM)
	write("crl.pem", crl)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	keygen := exec.CommandContext(ctx, engine, "--genkey", "tls-crypt", "tls-crypt.key")
	keygen.Dir = dir
	if output, err := keygen.CombinedOutput(); err != nil {
		t.Fatalf("create fixture control key: %v: %s", err, output)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	const common = "dev null\nca ca.pem\ntls-crypt tls-crypt.key\ntls-version-min 1.2\n" +
		"data-ciphers AES-256-GCM:AES-128-GCM\nallow-compression no\nverb 4\n"
	write("server.conf", []byte(common+"proto tcp-server\nlocal 127.0.0.1\n"+
		fmt.Sprintf("port %d\n", port)+
		"tls-server\ndh none\nremote-cert-tls client\ncert server.pem\nkey server-key.pem\ncrl-verify crl.pem\n"))
	write("client.conf", []byte(common+"proto tcp-client\nnobind\n"+
		fmt.Sprintf("remote 127.0.0.1 %d\n", port)+
		"tls-client\nremote-cert-tls server\nverify-x509-name rovunet-test-server name\ncert client.pem\nkey client-key.pem\n"))
	start := func(name string) string {
		t.Helper()
		logName := filepath.Join(dir, name+".log")
		log, err := os.OpenFile(logName, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, engine, "--config", name+".conf")
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, log, log
		err = cmd.Start()
		log.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		return logName
	}
	read := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	wait := func(path, marker string) {
		t.Helper()
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			if strings.Contains(strings.ToLower(read(path)), strings.ToLower(marker)) {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("missing OpenVPN result %q: %s", marker, read(path))
			case <-ticker.C:
			}
		}
	}
	serverLog := start("server")
	wait(serverLog, "Listening for incoming TCP connection")
	clientLog := start("client")
	if want == "" {
		wait(clientLog, "Initialization Sequence Completed")
		wait(serverLog, "Initialization Sequence Completed")
		return
	}
	wait(serverLog, want)
	if strings.Contains(read(clientLog), "Initialization Sequence Completed") ||
		strings.Contains(read(serverLog), "Initialization Sequence Completed") {
		t.Fatal("OpenVPN initialized a rejected session")
	}
}
