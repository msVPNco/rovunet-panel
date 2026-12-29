package openvpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// A distinct device and an exclusive table keep the test-only Serve path
// and all other tunnels independent. Never flush a host chain or enable
// forwarding on other interfaces.
const internetDevice = "rvovpn0"
const internetTable = "rovunet_ovpn"

var interfaceName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")

func internetRules(wan string) (string, error) {
	if !interfaceName.MatchString(wan) || wan == "lo" || wan == internetDevice {
		return "", errors.New("invalid OpenVPN outbound interface")
	}
	return fmt.Sprintf(`create table inet %[1]s
add chain inet %[1]s local { type filter hook input priority -10; policy accept; }
add rule inet %[1]s local iifname "%[2]s" drop
add chain inet %[1]s transit { type filter hook forward priority -10; policy accept; }
add rule inet %[1]s transit iifname "%[2]s" meta nfproto != ipv4 drop
add rule inet %[1]s transit iifname "%[2]s" ip saddr != 10.77.0.0/24 drop
add rule inet %[1]s transit iifname "%[2]s" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 } drop
add rule inet %[1]s transit iifname "%[2]s" oifname "%[3]s" ct state { new, established, related } accept
add rule inet %[1]s transit iifname "%[2]s" drop
add rule inet %[1]s transit oifname "%[2]s" iifname "%[3]s" ip daddr 10.77.0.0/24 ct state { established, related } accept
add rule inet %[1]s transit oifname "%[2]s" drop
add chain inet %[1]s natout { type nat hook postrouting priority srcnat; policy accept; }
add rule inet %[1]s natout iifname "%[2]s" oifname "%[3]s" ip saddr 10.77.0.0/24 masquerade
`, internetTable, internetDevice, wan), nil
}

func nft(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("OpenVPN firewall: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func InternetReady(wan string) error {
	if _, err := internetRules(wan); err != nil {
		return err
	}
	iface, e := net.InterfaceByName(wan)
	if e != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return errors.New("outbound interface is not up")
	}
	if _, err := net.InterfaceByName(internetDevice); err == nil {
		return errors.New("OpenVPN interface already exists")
	}
	prefix := netip.MustParsePrefix("10.77.0.0/24")
	routes, err := exec.Command("ip", "-4", "route", "show", "table", "all").Output()
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(routes), "\n") {
		for _, token := range strings.Fields(line) {
			if p, err := netip.ParsePrefix(token); err == nil && p.Bits() > 0 && p.Overlaps(prefix) {
				return errors.New("route overlaps 10.77.0.0/24")
			}
			if a, err := netip.ParseAddr(token); err == nil && prefix.Contains(a) {
				return errors.New("address overlaps 10.77.0.0/24")
			}
		}
	}
	if _, err := os.Stat("/usr/sbin/nft"); err != nil {
		return errors.New("install nftables first")
	}
	return nil
}

// ServeInternet only admits public IPv4 egress. Install the entire firewall
// transaction before creating the TUN and tear down after the child exits.
func (s Store) ServeInternet(ctx context.Context, engine, panel, wan string, log io.Writer) (err error) {
	if err = InternetReady(wan); err != nil {
		return err
	}
	oldWAN, err := forwardingState(wan)
	if err != nil {
		return fmt.Errorf("read outbound IPv4 forwarding: %w", err)
	}
	rules, err := internetRules(wan)
	if err != nil {
		return err
	}
	if oldWAN == "0" {
		// With input forwarding newly enabled on the WAN, keep unrelated
		// traffic on that interface from gaining a forwarding path.
		rules += fmt.Sprintf("add rule inet %s transit iifname \"%s\" oifname != \"%s\" drop\n", internetTable, wan, internetDevice)
	}
	if err = nft(rules); err != nil {
		return err
	}
	defer func() {
		if cleanup := nft("delete table inet " + internetTable + "\n"); cleanup != nil {
			err = errors.Join(err, cleanup)
		}
	}()
	removeForwardingRules, err := allowTunnelForwarding(wan)
	if err != nil {
		return fmt.Errorf("allow OpenVPN traffic in host forwarding firewall: %w", err)
	}
	defer func() {
		if cleanupErr := removeForwardingRules(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()
	cleanup, err := setupTunnel(wan, oldWAN)
	if err != nil {
		return fmt.Errorf("prepare OpenVPN interface forwarding: %w", err)
	}
	defer func() {
		if cleanupErr := cleanup(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()
	return s.serve(ctx, engine, panel, log, true)
}
