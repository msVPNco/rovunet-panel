package handlers

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run only inside the disposable namespace created by tools/openvpn/egress-lab.
func TestPrivateOpenVPNEgress(t *testing.T) {
	if os.Getenv("ROVUNET_TEST_OVPN_WAN") != "lab-wan" {
		t.Skip("requires isolated egress lab")
	}
	engine, panel := os.Getenv("ROVUNET_TEST_OPENVPN"), os.Getenv("ROVUNET_TEST_PANEL")
	if engine == "" || panel == "" {
		t.Fatal("missing test binaries")
	}
	c, _, _ := unlimitedFixture(t)
	ok16(t, installAccounting(c, nil))
	s := subscriptionStore(t, c)
	u := c.Users[0]
	ok16(t, userAccessAction(c, discardOutput{}, "openvpn-subscription", u.Username))
	path := filepath.Join(t.TempDir(), "client.ovpn")
	ok16(t, os.WriteFile(path, androidProfile(t, u), 0600))
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	client := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "nsenter", append([]string{"--net=/run/netns/openvpn-client"}, args...)...)
	}
	serverLog, err := os.CreateTemp(t.TempDir(), "log")
	ok16(t, err)
	defer serverLog.Close()
	clientLog, err := os.CreateTemp(t.TempDir(), "log")
	ok16(t, err)
	defer clientLog.Close()
	done := make(chan error, 1)
	go func() { done <- s.ServeInternet(ctx, engine, panel, "lab-wan", serverLog) }()
	wait := func(f *os.File, needle string) {
		t.Helper()
		for start := time.Now(); time.Since(start) < 12*time.Second; time.Sleep(50 * time.Millisecond) {
			b, _ := os.ReadFile(f.Name())
			if strings.Contains(string(b), needle) {
				return
			}
			select {
			case e := <-done:
				t.Fatalf("server exited before %s: %v", needle, e)
			default:
			}
		}
		b, _ := os.ReadFile(f.Name())
		t.Fatalf("missing %s: %s", needle, b)
	}
	wait(serverLog, "Listening for incoming TCP connection")
	vpn := client(engine, "--config", path, "--disable-dco", "--verb", "3")
	vpn.Stdout, vpn.Stderr = clientLog, clientLog
	ok16(t, vpn.Start())
	defer func() { _ = vpn.Process.Kill(); _ = vpn.Wait() }()
	wait(clientLog, "Initialization Sequence Completed")
	route, e := client("ip", "-4", "route", "get", "11.0.0.2").Output()
	ok16(t, e)
	if !strings.Contains(string(route), "dev tun") {
		t.Fatal("not routed over TUN")
	}
	check := client("python3", os.Getenv("ROVUNET_TEST_PROBE"), "client")
	if b, e := check.CombinedOutput(); e != nil {
		t.Fatalf("egress: %v %s", e, b)
	}
	for _, ip := range []string{"10.77.0.1", "192.168.9.9"} {
		if client("ping", "-c1", "-W1", ip).Run() == nil {
			t.Fatal("private address reachable")
		}
	}
	ok16(t, userAccessAction(c, discardOutput{}, "openvpn-revoke", u.Username))
	select {
	case e := <-done:
		if e == nil || !strings.Contains(e.Error(), "authorization changed") {
			t.Fatalf("unexpected termination %v", e)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("session survived revocation")
	}
	if exec.Command("nft", "list", "table", "inet", "rovunet_ovpn").Run() == nil {
		t.Fatal("table remained")
	}
	t.Log("private feed -> OpenVPN TCP -> TUN -> masquerade -> TLS and DNS; host/private isolation, live revocation and cleanup passed")
}
