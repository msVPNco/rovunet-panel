package network

import (
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

var listenerPID = regexp.MustCompile(`pid=([0-9]+)`)

// ServicePort permits an occupied port only when every reported socket owner
// is the exact running MainPID of the expected managed unit. No process is
// killed, stopped or adopted. Missing ownership information fails closed.
func ServicePort(port int, proto, unit string) error {
	if proto != "tcp" && proto != "udp" {
		return fmt.Errorf("unsupported port protocol %q", proto)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port")
	}
	if err := PortFree(port, proto); err == nil {
		return nil
	}
	conflict := fmt.Errorf("port %d/%s is occupied; existing listener retained; review conflict with %s", port, proto, unit)
	if !strings.HasPrefix(unit, "rovunet-") || strings.ContainsAny(unit, "/\n\r \t") {
		return conflict
	}
	pid, err := exec.Command("systemctl", "show", unit, "--property=MainPID", "--value").Output()
	if err != nil {
		return conflict
	}
	expected := strings.TrimSpace(string(pid))
	n, err := strconv.Atoi(expected)
	if err != nil || n < 1 {
		return conflict
	}
	flag := "-t"
	if proto == "udp" {
		flag = "-u"
	}
	sockets, err := exec.Command("ss", "-H", "-n", "-l", flag, "-p", fmt.Sprintf("sport = :%d", port)).Output()
	if err != nil || !ownedSocketLines(string(sockets), expected) {
		return conflict
	}
	return nil
}

func ownedSocketLines(output, expected string) bool {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if strings.TrimSpace(output) == "" {
		return false
	}
	for _, line := range lines {
		owners := listenerPID.FindAllStringSubmatch(line, -1)
		if len(owners) == 0 {
			return false
		}
		for _, owner := range owners {
			if owner[1] != expected {
				return false
			}
		}
	}
	return true
}
