package openvpn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Enable IPv4 forwarding only on the two incoming interfaces of this
// tunnel, for the lifetime of the service. In particular, do not toggle
// ip_forward, which resets IPv4 parameters on every interface.
func forwardingState(iface string) (string, error) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + iface + "/forwarding")
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	if value != "0" && value != "1" {
		return "", errors.New("unknown interface forwarding state")
	}
	return value, nil
}

func setForwarding(iface, value string) error {
	return os.WriteFile("/proc/sys/net/ipv4/conf/"+iface+"/forwarding", []byte(value+"\n"), 0)
}

func setupTunnel(wan, oldWAN string) (cleanup func() error, err error) {
	if err := exec.Command("/usr/sbin/ip", "tuntap", "add", "dev", internetDevice, "mode", "tun").Run(); err != nil {
		return nil, fmt.Errorf("create OpenVPN TUN: %w", err)
	}
	restoreWAN := false
	cleanup = func() error {
		deleteErr := exec.Command("/usr/sbin/ip", "tuntap", "del", "dev", internetDevice, "mode", "tun").Run()
		if restoreWAN {
			return errors.Join(deleteErr, setForwarding(wan, oldWAN))
		}
		return deleteErr
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, cleanup())
		}
	}()
	if err = setForwarding(internetDevice, "1"); err != nil {
		return cleanup, err
	}
	if oldWAN == "0" {
		if err = setForwarding(wan, "1"); err != nil {
			return cleanup, err
		}
		restoreWAN = true
	}
	return cleanup, nil
}

// An additional filter chain can reject traffic after the panel's nft chain
// accepts it. Give the usual iptables/UFW FORWARD chain narrowly scoped
// allowances. The earlier nft guard still rejects LAN and metadata traffic.
func allowTunnelForwarding(wan string) (func() error, error) {
	iptables, err := exec.LookPath("iptables")
	if err != nil {
		return func() error { return nil }, nil
	}
	rules := [][]string{
		{"-i", internetDevice, "-o", wan, "-s", "10.77.0.0/24", "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED"},
		{"-i", wan, "-o", internetDevice, "-d", "10.77.0.0/24", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"},
	}
	var added [][]string
	change := func(action string, rule []string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		args := append([]string{"-w", "5", action, "FORWARD"}, rule...)
		return exec.CommandContext(ctx, iptables, args...).Run()
	}
	cleanup := func() error {
		var err error
		for _, rule := range added {
			if change("-C", rule) == nil {
				err = errors.Join(err, change("-D", rule))
			}
		}
		return err
	}
	for _, spec := range rules {
		rule := append(spec, "-m", "comment", "--comment", "rovunet-openvpn-internet", "-j", "ACCEPT")
		if change("-C", rule) == nil {
			continue
		}
		if err := change("-I", rule); err != nil {
			return nil, errors.Join(err, cleanup())
		}
		added = append(added, rule)
	}
	return cleanup, nil
}
