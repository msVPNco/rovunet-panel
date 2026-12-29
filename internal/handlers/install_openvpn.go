package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/access"
	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/network"
	"github.com/msVPNco/rovunet-panel/internal/openvpn"
)

const internetUnitPrefix = "rovunet-openvpn-internet@"
const internetUnitPath = "/etc/systemd/system/" + internetUnitPrefix + ".service"

func openVPNDeliveryEligible(cfg *config.Config, u *config.UserConfig) bool {
	if cfg.RecoverySealed || cfg.Warp.Enabled || SubscriptionURL(cfg, *u) == "" {
		return false
	}
	_, reason := access.UnrestrictedLocal(cfg, u.AccountID, u.PeriodID)
	return reason == ""
}

func automaticOpenVPN(cfg *config.Config, out actions.OutputWriter) error {
	if cfg.RecoverySealed || cfg.Warp.Enabled || subscriptionHost(cfg) == "" {
		return nil
	}
	if err := cfg.ValidateSubscriptionTokens(); err != nil {
		return err
	}
	store := openvpn.Store{Dir: openVPNDir, Config: cfg.Path()}
	result := func() error {
		lock, err := os.OpenFile(filepath.Join(filepath.Dir(cfg.Path()), ".openvpn-install.lock"),
			os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
			return err
		}
		if err := cfg.RefreshIfChanged(); err != nil {
			return err
		}
		var eligible bool
		for i := range cfg.Users {
			eligible = eligible || openVPNDeliveryEligible(cfg, &cfg.Users[i])
		}
		if !eligible {
			return nil
		}
		return provisionOpenVPN(cfg, out, store)
	}()
	if result != nil {
		return fmt.Errorf("OpenVPN setup pending: %w", result)
	}
	return nil
}

func provisionOpenVPN(cfg *config.Config, out actions.OutputWriter, store openvpn.Store) error {
	if err := ensureOpenVPNPackages(); err != nil {
		return err
	}
	wan, source, err := defaultOpenVPNRoute()
	if err != nil {
		return err
	}
	if current, err := store.AutomaticInterface(); err == nil && current != wan {
		return fmt.Errorf("outbound interface changed from %s to %s; existing OpenVPN service retained", current, wan)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	unit := internetUnitPrefix + wan + ".service"
	if err := checkOpenVPNUnitConflicts(unit); err != nil {
		return err
	}
	ep, err := store.Endpoint()
	if os.IsNotExist(err) {
		ep = openvpn.Endpoint{Host: cfg.PublicAddress, Port: 1194}
		if ep.Host == "" {
			if !publicOpenVPNAddress(source) {
				return errors.New("set the public IPv4 address or direct hostname in panel Network settings")
			}
			ep.Host = source.String()
		}
		if err := network.PortFree(int(ep.Port), "tcp"); err != nil {
			return err
		}
		if err := openvpn.InternetReady(wan); err != nil {
			return err
		}
		if err := store.Init(ep); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := openvpn.InstallInternetUnit(internetUnitPath); err != nil {
		return err
	}
	if _, err := openVPNSystemctl("daemon-reload"); err != nil {
		return err
	}
	state, err := readOpenVPNUnit(unit)
	if err != nil {
		return err
	}
	started := false
	complete := false
	defer func() {
		if started && !complete {
			if _, err := openVPNSystemctl("stop", unit); err != nil {
				out.Error("OpenVPN cleanup failed: " + err.Error())
			}
		}
	}()
	if state.pid == 0 {
		if err := network.PortFree(int(ep.Port), "tcp"); err != nil {
			return err
		}
		if err := openvpn.InternetReady(wan); err != nil {
			return err
		}
		started = true
		if _, err := openVPNSystemctl("start", unit); err != nil {
			return err
		}
	} else {
		// Upgrade the running supervisor once when the installed executable
		// changes. Its CA, endpoint, clients and enablement are retained.
		proc := fmt.Sprintf("/proc/%d/exe", state.pid)
		installed, a := os.Stat("/usr/local/bin/rovunet")
		current, b := os.Stat(proc)
		if a != nil || b != nil {
			return errors.Join(a, b)
		}
		exe, err := os.Readlink(proc)
		if err != nil || (exe != "/usr/local/bin/rovunet" && exe != "/usr/local/bin/rovunet (deleted)") {
			return errors.New("OpenVPN supervisor belongs to an unexpected executable")
		}
		if !os.SameFile(installed, current) {
			if _, err := openVPNSystemctl("restart", unit); err != nil {
				return err
			}
		}
	}
	if err := waitOpenVPNReady(unit, ep.Port); err != nil {
		return err
	}
	if err := network.AllowOwnedPort("rovunet-openvpn-internet", int(ep.Port), "tcp"); err != nil {
		return fmt.Errorf("open TCP port %d in host firewall: %w", ep.Port, err)
	}
	if _, err := openVPNSystemctl("enable", unit); err != nil {
		return err
	}
	if err := store.MarkAutomatic(wan); err != nil {
		return err
	}
	complete = true
	out.Success(fmt.Sprintf("OpenVPN TCP %d ready and enabled at boot; preparing eligible private subscriptions", ep.Port))
	return WriteSubscriptions(cfg, out)
}

func publicOpenVPNAddress(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

func defaultOpenVPNRoute() (string, netip.Addr, error) {
	data, err := exec.Command("/usr/sbin/ip", "-j", "-4", "route", "get", "1.1.1.1").Output()
	var routes []struct {
		Device string `json:"dev"`
		Source string `json:"prefsrc"`
	}
	if err != nil || json.Unmarshal(data, &routes) != nil || len(routes) != 1 || routes[0].Device == "" {
		return "", netip.Addr{}, errors.New("cannot determine the outbound IPv4 interface")
	}
	wan := routes[0].Device
	src, _ := netip.ParseAddr(routes[0].Source)
	if !regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$").MatchString(wan) || wan == "lo" || wan == "rvovpn0" {
		return "", netip.Addr{}, errors.New("invalid outbound IPv4 interface")
	}
	return wan, src, nil
}

func ensureOpenVPNPackages() error {
	if info, err := os.Stat("/dev/net/tun"); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return errors.New("the VPS must provide /dev/net/tun")
	}
	bins := map[string][]string{
		"openvpn": {openvpn.EnginePath}, "nftables": {"/usr/sbin/nft"},
		"iproute2": {"/usr/sbin/ip", "/usr/bin/ss"},
	}
	var missing []string
	for _, name := range []string{"openvpn", "nftables", "iproute2"} {
		for _, path := range bins[name] {
			if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
				missing = append(missing, name)
				break
			}
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if _, err := os.Stat("/usr/bin/apt-get"); err != nil {
		return fmt.Errorf("missing OpenVPN prerequisites: %s", strings.Join(missing, ", "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	args := append([]string{"-o", "DPkg::Lock::Timeout=30", "install", "-y", "--no-install-recommends", "--no-remove"}, missing...)
	install := func(args ...string) error {
		cmd := exec.CommandContext(ctx, "/usr/bin/apt-get", args...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		return cmd.Run()
	}
	if err := install(args...); err != nil {
		if err := install("update"); err != nil {
			return fmt.Errorf("refresh package indexes for OpenVPN: %w", err)
		}
		if err := install(args...); err != nil {
			return fmt.Errorf("install OpenVPN prerequisites: %w", err)
		}
	}
	return nil
}

func openVPNSystemctl(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return b, fmt.Errorf("systemctl %s: %w: %s", args[0], err, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func checkOpenVPNUnitConflicts(want string) error {
	for _, verb := range []string{"list-unit-files", "list-units"} {
		b, err := openVPNSystemctl(verb, "--no-pager", "--no-legend",
			"rovunet-openvpn-preview.service", internetUnitPrefix+"*.service")
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "● "))
			if len(f) < 2 || f[0] == want || f[0] == internetUnitPrefix+".service" {
				continue
			}
			if verb == "list-units" || strings.HasPrefix(f[1], "enabled") {
				return fmt.Errorf("another OpenVPN unit is active or enabled: %s", f[0])
			}
		}
	}
	return nil
}

type openVPNUnitState struct {
	pid    int
	active bool
}

func readOpenVPNUnit(unit string) (openVPNUnitState, error) {
	out, err := openVPNSystemctl("show", "-p", "FragmentPath", "-p", "DropInPaths", "-p", "MainPID", "-p", "ActiveState", unit)
	if err != nil {
		return openVPNUnitState{}, err
	}
	props := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		if key, val, ok := strings.Cut(line, "="); ok {
			props[key] = val
		}
	}
	if props["FragmentPath"] != internetUnitPath || props["DropInPaths"] != "" {
		return openVPNUnitState{}, errors.New("unexpected OpenVPN unit path or override; service retained")
	}
	pid, err := strconv.Atoi(props["MainPID"])
	if err != nil {
		return openVPNUnitState{}, errors.New("cannot identify OpenVPN supervisor")
	}
	return openVPNUnitState{pid: pid, active: props["ActiveState"] == "active"}, nil
}

var openVPNListenerPID = regexp.MustCompile(`pid=([0-9]+)`)

func waitOpenVPNReady(unit string, port uint16) error {
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		state, err := readOpenVPNUnit(unit)
		if err != nil {
			return err
		}
		if state.active && state.pid > 0 && openVPNListening(state.pid, port) {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("OpenVPN did not establish its TCP listener, TUN and NAT; see OpenVPN status")
}

func openVPNListening(pid int, port uint16) bool {
	tun, err := net.InterfaceByName("rvovpn0")
	if err != nil || tun.Flags&net.FlagUp == 0 {
		return false
	}
	addrs, err := tun.Addrs()
	if err != nil {
		return false
	}
	ready := false
	for _, addr := range addrs {
		ready = ready || addr.String() == "10.77.0.1/24"
	}
	if !ready || exec.Command("/usr/sbin/nft", "list", "table", "inet", "rovunet_ovpn").Run() != nil {
		return false
	}
	sockets, err := exec.Command("/usr/bin/ss", "-Hlnpt", fmt.Sprintf("sport = :%d", port)).Output()
	if err != nil || len(sockets) == 0 {
		return false
	}
	found := false
	for _, line := range strings.Split(strings.TrimSpace(string(sockets)), "\n") {
		pids := openVPNListenerPID.FindAllStringSubmatch(line, -1)
		if len(pids) == 0 {
			return false
		}
		for _, match := range pids {
			path := filepath.Join("/proc", match[1])
			exe, err := os.Readlink(filepath.Join(path, "exe"))
			status, statusErr := os.ReadFile(filepath.Join(path, "status"))
			if err != nil || statusErr != nil || exe != openvpn.EnginePath ||
				!strings.Contains("\n"+string(status), fmt.Sprintf("\nPPid:\t%d\n", pid)) {
				return false
			}
			found = true
		}
	}
	return found
}
