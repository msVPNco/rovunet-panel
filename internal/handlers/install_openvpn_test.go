package handlers

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/openvpn"
)

func TestAutomaticOpenVPNEnrollmentPreservesAndRevokes(t *testing.T) {
	cfg := fixture16(t)
	store := subscriptionStore(t, cfg)
	original := cfg.Users[0]
	standalone, err := store.Issue(original.Username)
	ok16(t, err)
	raw, err := os.ReadFile(standalone)
	ok16(t, err)
	check := func(u config.UserConfig, present bool) {
		t.Helper()
		for _, client := range []string{"android", "windows"} {
			has := slices.ContainsFunc(savedSubscription(t, u, client).Items, func(item subItem) bool {
				return item.ID == openvpn.SubscriptionID
			})
			if has != present {
				t.Fatalf("%s %s: got enrollment %t", u.Username, client, has)
			}
		}
	}
	ok16(t, WriteSubscriptions(cfg, discardOutput{}))
	check(original, false)
	check(cfg.Users[1], false)
	ok16(t, store.MarkAutomatic("eth0"))
	ok16(t, WriteSubscriptions(cfg, discardOutput{}))
	check(original, true)
	check(cfg.Users[1], true)
	body := androidProfile(t, original)
	if !bytes.Equal(body, raw) {
		t.Fatal("automatic setup changed a previously issued valid leaf")
	}
	ca, err := os.ReadFile(filepath.Join(store.Dir, "ca.pem"))
	ok16(t, err)
	ok16(t, WriteSubscriptions(cfg, discardOutput{}))
	if !bytes.Equal(androidProfile(t, original), raw) {
		t.Fatal("a second publication rotated the credential")
	}

	newAccount := newUser("lateuser", "Synthetic-Password-4298", 0, 0, time.Now())
	cfg.AddUser(newAccount)
	ok16(t, cfg.Save())
	ok16(t, WriteSubscriptions(cfg, discardOutput{}))
	check(*cfg.GetUser(newAccount.Username), true)
	if bytes.Equal(androidProfile(t, *cfg.GetUser(newAccount.Username)), raw) {
		t.Fatal("different accounts shared a credential")
	}
	ok16(t, store.Revoke(original.Username))
	ok16(t, WriteSubscriptions(cfg, discardOutput{}))
	check(original, false)
	if _, err := os.Stat(standalone); !os.IsNotExist(err) {
		t.Fatal("publication recreated a revoked profile")
	}
	latest, err := os.ReadFile(filepath.Join(store.Dir, "ca.pem"))
	ok16(t, err)
	if !bytes.Equal(latest, ca) {
		t.Fatal("a refresh replaced the OpenVPN CA")
	}
	ok16(t, userAccessAction(cfg, discardOutput{}, "openvpn-subscription", original.Username))
	check(original, true)
}

func TestAutomaticOpenVPNKeepsRestrictedAccountsOut(t *testing.T) {
	cfg := fixture16(t)
	store := subscriptionStore(t, cfg)
	names := []string{"limited", "timed", "donated", "federated"}
	for i, name := range names {
		u := newUser(name, "Synthetic-Password-4298", 0, 0, time.Now())
		switch i {
		case 0:
			u.QuotaGB = 50
		case 1:
			u.ExpiresAt = time.Now().Add(time.Hour).Format(time.RFC3339)
		case 2:
			u.Donation = true
		case 3:
			u.FederationGrant = "synthetic-federation-grant"
		}
		cfg.AddUser(u)
	}
	ok16(t, cfg.Save())
	ok16(t, store.MarkAutomatic("eth0"))
	ok16(t, WriteSubscriptions(cfg, discardOutput{}))
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(store.Dir, name+".ovpn")); !os.IsNotExist(err) {
			t.Fatalf("profile issued for %s", name)
		}
	}
}

// Run only in the disposable egress lab with its systemctl fixture. The
// supervisor and OpenVPN executable must both be real processes.
func TestAutomaticOpenVPNHost(t *testing.T) {
	if os.Getenv("ROVUNET_TEST_AUTO_OVPN") != "isolated-egress-lab" {
		t.Skip("requires isolated host, lab peer and systemctl fixture")
	}
	c := fixture16(t)
	c.PublicAddress = "192.0.2.1"
	ok16(t, c.SaveTo(config.DefaultConfigFile))
	ok16(t, installAccounting(c, nil))
	before := c.Users[0]
	unit := internetUnitPrefix + "lab-wan.service"
	t.Cleanup(func() { _, _ = openVPNSystemctl("stop", unit) })
	// A foreign listener cannot be taken over and setup cannot publish on
	// that port. Once released, the same operation can be safely retried.
	busy, err := net.Listen("tcp", ":1194")
	ok16(t, err)
	e := automaticOpenVPN(c, discardOutput{})
	ok16(t, busy.Close())
	if e == nil || !strings.Contains(e.Error(), "1194/tcp is already in use") {
		t.Fatalf("occupied-port setup should fail, got %v", e)
	}
	s := openvpn.Store{Dir: openVPNDir, Config: c.Path()}
	if _, err := s.Endpoint(); !os.IsNotExist(err) {
		t.Fatal("foreign port conflict changed credentials")
	}
	ok16(t, automaticOpenVPN(c, discardOutput{}))
	document := androidProfile(t, before)
	if document == nil {
		t.Fatal("automatic setup did not publish the enrolled profile")
	}
	state, err := readOpenVPNUnit(unit)
	ok16(t, err)
	if !state.active || !openVPNListening(state.pid, 1194) {
		t.Fatal("wrong listener ownership")
	}
	ok16(t, automaticOpenVPN(c, discardOutput{}))
	again, err := readOpenVPNUnit(unit)
	ok16(t, err)
	if again != state || !bytes.Equal(document, androidProfile(t, before)) {
		t.Fatal("repeated setup restarted the unit or reissued a profile")
	}

	// Simulate start-after-reboot with the saved enablement and the same CA.
	_, err = openVPNSystemctl("is-enabled", unit)
	ok16(t, err)
	_, err = openVPNSystemctl("stop", unit)
	ok16(t, err)
	_, err = openVPNSystemctl("start", unit)
	ok16(t, err)
	ok16(t, waitOpenVPNReady(unit, 1194))
	work := t.TempDir()
	path := filepath.Join(work, "test.ovpn")
	ok16(t, os.WriteFile(path, document, 0600))
	clientLog, err := os.Create(filepath.Join(work, "client.log"))
	ok16(t, err)
	defer clientLog.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := func(command ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "nsenter", append([]string{"--net=/run/netns/openvpn-client"}, command...)...)
	}
	vpn := client("/usr/sbin/openvpn", "--config", path, "--disable-dco", "--verb", "3")
	vpn.Stdout, vpn.Stderr = clientLog, clientLog
	ok16(t, vpn.Start())
	defer func() { _ = vpn.Process.Kill(); _ = vpn.Wait() }()
	for {
		data, err := os.ReadFile(clientLog.Name())
		ok16(t, err)
		if bytes.Contains(data, []byte("Initialization Sequence Completed")) {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("enrolled client could not connect after unit restart")
		}
		time.Sleep(50 * time.Millisecond)
	}
	ok16(t, client("python3", os.Getenv("ROVUNET_TEST_PROBE"), "client").Run())
	if client("ping", "-c1", "-W1", "192.168.9.9").Run() == nil {
		t.Fatal("private peer is reachable from OpenVPN")
	}
	t.Log("automatic setup, conflict retry, persistence, real TUN DNS and TLS with global forwarding off passed")
}
