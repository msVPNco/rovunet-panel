package handlers

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/coreinstall"
	"github.com/msVPNco/rovunet-panel/internal/coreplan"
	"github.com/msVPNco/rovunet-panel/internal/protocols"
	"github.com/msVPNco/rovunet-panel/internal/service"
	"github.com/msVPNco/rovunet-panel/internal/version"
	"github.com/msVPNco/rovunet-panel/internal/warp"
)

func handleSystemDiag(ctx *actions.Context) error {
	cfg := ctx.Config.(*config.Config)
	out := ctx.Output

	out.Print("")
	out.Print("  Rovunet Panel Diagnostics")
	out.Print("  " + version.String())
	out.Print("  ────────────────────────────────────────")

	pass := 0
	warn := 0
	fail := 0

	check := func(label string, ok bool, detail string) {
		if ok {
			pass++
			out.Success(fmt.Sprintf("%-40s %s", label, detail))
		} else {
			fail++
			out.Error(fmt.Sprintf("%-40s %s", label, detail))
		}
	}

	info := func(label string, detail string) {
		warn++
		out.Warning(fmt.Sprintf("%-40s %s", label, detail))
	}

	// ── System ──────────────────────────────────────────────
	out.Print("")
	out.Print("  System")
	out.Print("  ──────")

	// System user
	_, err := user.Lookup(config.SystemUser)
	check("System user (rovunet)", err == nil, boolStr(err == nil, "exists", "missing — run install"))

	// Config directory
	_, err = os.Stat(config.DefaultConfigDir)
	check("Config directory", err == nil, config.DefaultConfigDir)

	// Tunnel directory
	_, err = os.Stat(config.DefaultTunnelDir)
	check("Tunnel directory", err == nil, config.DefaultTunnelDir)

	// Config file
	_, cfgErr := config.Load()
	check("Config file", cfgErr == nil, boolStr(cfgErr == nil, "valid", fmt.Sprintf("error: %v", cfgErr)))

	// systemd-resolved stub
	stubDisabled := isResolvedStubDisabled()
	hasDNSTunnels := false
	for _, t := range cfg.Tunnels {
		if t.Enabled && t.IsDNSTunnel() {
			hasDNSTunnels = true
			break
		}
	}
	if hasDNSTunnels {
		check("systemd-resolved stub", stubDisabled, boolStr(stubDisabled, "disabled", "still active — port 53 conflict"))
	}

	// ── Tunnels ─────────────────────────────────────────────
	out.Print("")
	out.Print(fmt.Sprintf("  Tunnels (%d configured)", len(cfg.Tunnels)))
	out.Print("  ───────")

	if len(cfg.Tunnels) == 0 {
		info("No tunnels configured", "run install or tunnel add")
	}

	for _, t := range cfg.Tunnels {
		if !t.Enabled {
			info("["+t.Tag+"] service", "disabled in configuration")
			continue
		}
		// Direct transports use system services (sshd, microsocks), not rovunet-managed ones
		if t.IsDirectTransport() {
			continue
		}

		tag := t.Tag
		isExternal := t.Transport == config.TransportExternal

		// Service status (external tunnels have no managed service)
		if isExternal {
			out.Info(fmt.Sprintf("%-40s %s", fmt.Sprintf("[%s] service", tag), "external (user-managed)"))
		} else {
			svcName := service.TunnelServiceName(tag)
			svcExists := service.Exists(svcName)
			status := "missing"
			if svcExists {
				status, _ = service.Status(svcName)
			}

			svcOK := status == "active"
			check(fmt.Sprintf("[%s] service", tag), svcOK,
				boolStr(svcOK, "active", status))

			if svcExists && !svcOK {
				showRecentLogs(out, svcName)
			}

			// Service enabled (survives reboot)
			if svcExists {
				enabled := isServiceEnabled(svcName)
				check(fmt.Sprintf("[%s] enabled at boot", tag), enabled,
					boolStr(enabled, "yes", "no — will not start after reboot"))
			}
		}

		// Tunnel directory
		tunnelDir := config.TunnelDir(tag)
		_, err := os.Stat(tunnelDir)
		check(fmt.Sprintf("[%s] tunnel directory", tag), err == nil, tunnelDir)

		// Transport-specific file checks
		switch t.Transport {
		case config.TransportDNSTT:
			if t.DNSTT != nil {
				checkFileExists(check, tag, "private key", t.DNSTT.PrivateKey)
			}
		case config.TransportVayDNS:
			if t.VayDNS != nil {
				checkFileExists(check, tag, "private key", t.VayDNS.PrivateKey)
			}
		case config.TransportSoar:
			if t.Soar != nil {
				checkFileExists(check, tag, "private key", t.Soar.PrivateKey)
			}
		case config.TransportSlipstream:
			if t.Slipstream != nil {
				checkFileExists(check, tag, "certificate", t.Slipstream.Cert)
				checkFileExists(check, tag, "key", t.Slipstream.Key)
			}
		case config.TransportNaive:
			if t.Naive != nil && t.Naive.Port > 0 {
				portOK := isPortListening(t.Naive.Port, "tcp")
				check(fmt.Sprintf("[%s] port %d/tcp", tag, t.Naive.Port), portOK,
					boolStr(portOK, "listening"+portOwnerNote(t.Naive.Port, "tcp"), "not listening — Caddy is up but holds no port"))
			}
		case config.TransportStunTLS:
			// A fronted tunnel rides the NaiveProxy Caddy and has no port of its own.
			if sc := t.StunTLS; sc != nil && sc.Fronted() {
				out.Info(fmt.Sprintf("%-40s %s", fmt.Sprintf("[%s] port", tag), fmt.Sprintf("none of its own (carried by %s)", sc.Front)))
			} else if sc != nil && sc.Port > 0 {
				portOK := isPortListening(sc.Port, "tcp")
				check(fmt.Sprintf("[%s] port %d/tcp", tag, sc.Port), portOK,
					boolStr(portOK, "listening"+portOwnerNote(sc.Port, "tcp"), "not listening"))
			}
		case config.TransportVLESS:
			if v := t.VLESS; v != nil {
				checkFileExists(check, tag, "uuid secret", v.SecretFile)
				if v.TLS {
					checkFileExists(check, tag, "certificate", v.Cert)
					checkFileExists(check, tag, "key", v.Key)
				}
				portOK := isPortListening(v.Port, "tcp")
				check(fmt.Sprintf("[%s] port %d/tcp", tag, v.Port), portOK,
					boolStr(portOK, "listening"+portOwnerNote(v.Port, "tcp"), "not listening"))
			}
		}

		// Port check for DNS tunnels
		if t.IsDNSTunnel() && t.Port > 0 {
			portOK := isPortListening(t.Port, "udp")
			if isExternal {
				// External: port not listening is expected if user hasn't started their service
				if portOK {
					check(fmt.Sprintf("[%s] port %d/udp", tag, t.Port), true, "listening")
				} else {
					out.Info(fmt.Sprintf("%-40s %s", fmt.Sprintf("[%s] port %d/udp", tag, t.Port), "not listening (start your service)"))
				}
			} else {
				check(fmt.Sprintf("[%s] port %d/udp", tag, t.Port), portOK,
					boolStr(portOK, "listening"+portOwnerNote(t.Port, "udp"), "not listening"))
			}
		}
	}

	// ── Services ────────────────────────────────────────────
	out.Print("")
	out.Print("  Infrastructure Services")
	out.Print("  ───────────────────────")

	// DNS router
	if hasDNSTunnels {
		routerExists := service.Exists("rovunet-dnsrouter")
		if routerExists {
			status, _ := service.Status("rovunet-dnsrouter")
			routerOK := status == "active"
			check("DNS router service", routerOK,
				boolStr(routerOK, "active", status))
			if !routerOK {
				showRecentLogs(out, "rovunet-dnsrouter")
			}

			enabled := isServiceEnabled("rovunet-dnsrouter")
			check("DNS router enabled at boot", enabled,
				boolStr(enabled, "yes", "no — will not start after reboot"))
		} else {
			check("DNS router service", false, "not installed")
		}

		port53OK := isPortListening(53, "udp")
		check("Port 53/udp", port53OK,
			boolStr(port53OK, "listening"+portOwnerNote(53, "udp"), "not listening — DNS tunnels unreachable"))
	}

	// SOCKS5 proxy
	socksExists := service.Exists("rovunet-socks5")
	if socksExists {
		status, _ := service.Status("rovunet-socks5")
		socksOK := status == "active"
		check("SOCKS5 proxy service", socksOK,
			boolStr(socksOK, "active", status))
		if !socksOK {
			showRecentLogs(out, "rovunet-socks5")
		}

		port1080OK := isPortListening(1080, "tcp")
		check("Port 1080/tcp", port1080OK,
			boolStr(port1080OK, "listening"+portOwnerNote(1080, "tcp"), "not listening"))
	}

	// WARP
	if cfg.Warp.Enabled {
		out.Print("")
		out.Print("  WARP Routing")
		out.Print("  ────────────")

		warpExists := service.Exists("rovunet-warp")
		if warpExists {
			status, _ := service.Status("rovunet-warp")
			warpOK := status == "active"
			check("WARP service", warpOK,
				boolStr(warpOK, "active", status))
			if !warpOK {
				showRecentLogs(out, "rovunet-warp")
			}
		} else {
			check("WARP service", false, "enabled in config but service missing")
		}

		// WireGuard interface
		wgUp := interfaceExists("wg0")
		check("WireGuard interface (wg0)", wgUp,
			boolStr(wgUp, "up", "missing — WARP tunnel not established"))

		// WireGuard handshake
		if wgUp {
			hsAge, hsOK := wgLatestHandshake()
			if hsOK {
				check("WireGuard handshake", hsAge < 3*time.Minute,
					boolStr(hsAge < 3*time.Minute,
						fmt.Sprintf("%s ago", hsAge.Truncate(time.Second)),
						fmt.Sprintf("%s ago — tunnel may be stale", hsAge.Truncate(time.Second))))
			} else {
				check("WireGuard handshake", false, "never completed — endpoint unreachable?")
			}
		}

		// Routing table 200
		hasRoute := routeTableHasDefault(warp.RouteTable)
		check("Routing table 200", hasRoute,
			boolStr(hasRoute, "default route via wg0", "no default route — traffic bypasses WARP"))

		// Policy routing rules for managed UIDs
		expectedUIDs := collectExpectedWarpUIDs(cfg)
		rules := listIPRules(warp.RouteTable)
		allRulesOK := true
		for label, uid := range expectedUIDs {
			found := uidInRules(uid, rules)
			check(fmt.Sprintf("ip rule for %s (uid %d)", label, uid), found,
				boolStr(found, "present", "MISSING — traffic from this user bypasses WARP"))
			if !found {
				allRulesOK = false
			}
		}
		if len(expectedUIDs) == 0 {
			info("WARP routing rules", "no managed UIDs found — no traffic will route through WARP")
		} else if !allRulesOK {
			out.Info("  Hint: run 'rovunet restart' or re-enable WARP to fix missing rules")
		}

		// SOCKS5 service user
		if service.Exists("rovunet-socks5") {
			actualUser := service.GetUser("rovunet-socks5")
			userOK := actualUser == warp.SocksUser
			check("SOCKS5 service user", userOK,
				boolStr(userOK,
					fmt.Sprintf("%s (correct)", actualUser),
					fmt.Sprintf("%s — should be %s; run 'rovunet restart' to fix", actualUser, warp.SocksUser)))
		}

		// NaiveProxy service users
		for _, t := range cfg.Tunnels {
			if t.Transport == config.TransportNaive {
				svcName := service.TunnelServiceName(t.Tag)
				if service.Exists(svcName) {
					actualUser := service.GetUser(svcName)
					userOK := actualUser == warp.NaiveUser
					check(fmt.Sprintf("[%s] NaiveProxy user", t.Tag), userOK,
						boolStr(userOK,
							fmt.Sprintf("%s (correct)", actualUser),
							fmt.Sprintf("%s — should be %s; re-enable WARP to fix", actualUser, warp.NaiveUser)))
				}
			}
		}

	}

	// ── Xray cores ──────────────────────────────────────────
	cores, coreListErr := coreinstall.List()
	out.Print("")
	out.Print(fmt.Sprintf("  Managed cores (%d installed)", len(cores)))
	out.Print("  ──────────")
	severity, detail := diagnosticCoreInventoryFinding(len(cores), coreListErr)
	switch severity {
	case "error":
		check("Managed core inventory", false, detail)
	case "warning":
		info("Managed core inventory", detail)
	}
	if coreListErr == nil && len(cores) > 0 {
		certCores := 0
		for _, c := range cores {
			if b, e := os.ReadFile(filepath.Join(coreinstall.Root, c.Name, "state.json")); e == nil {
				active, reason, e := diagnosticCoreExpectedActive(b)
				if e != nil {
					check("["+c.Name+"] state", false, "invalid state metadata")
					continue
				}
				if !active {
					info("["+c.Name+"] service", reason)
					continue
				}
			}
			svc := coreinstall.ServiceName(c.Name)
			status := "missing"
			if service.Exists(svc) {
				status, _ = service.Status(svc)
			}
			check(fmt.Sprintf("[%s] %s service", c.Name, c.Protocol), status == "active", boolStr(status == "active", "active", status))
			if status != "active" && service.Exists(svc) {
				showRecentLogs(out, svc)
			}
			if service.Exists(svc) {
				en := isServiceEnabled(svc)
				check(fmt.Sprintf("[%s] enabled at boot", c.Name), en, boolStr(en, "yes", "no — will not start after reboot"))
			}
			listening := isPortListening(c.Port, c.Proto)
			check(fmt.Sprintf("[%s] listening on %s/%d", c.Name, c.Proto, c.Port), listening, boolStr(listening, "yes"+portOwnerNote(c.Port, c.Proto), "nothing listens"))

			if coreinstall.UsesQuotaBridge(c.Name) {
				out.Info(fmt.Sprintf("[%s] finite traffic: enforced by the shared SQLite relay; engine counters are not the quota authority", c.Name))
			} else if coreplan.Metered(c.Protocol) {
				if coreinstall.StatsWorking(c.Name) {
					detail := "answering (traffic-limited accounts may use this core)"
					if !protocols.QuotaEligible(c.Protocol) {
						detail = "answering; traffic-limited accounts excluded until durable per-account accounting is validated; revocation restarts this compatibility core"
					}
					check(fmt.Sprintf("[%s] traffic statistics", c.Name), true, detail)
				} else {
					info(fmt.Sprintf("[%s] traffic statistics", c.Name), "no answer: traffic-limited users are not given this core's config")
				}
			}

			exp, has, err := coreinstall.CertExpiry(c.Name)
			if !has {
				continue
			}
			certCores++
			switch {
			case err != nil:
				check(fmt.Sprintf("[%s] TLS certificate", c.Name), false, err.Error())
			default:
				days := int(time.Until(exp).Hours() / 24)
				check(fmt.Sprintf("[%s] TLS certificate", c.Name), days >= 7,
					boolStr(days >= 7, fmt.Sprintf("valid %d more days", days), fmt.Sprintf("expires in %d days — renewal not working", days)))
			}
		}
		if certCores > 0 {
			ok := coreinstall.CertTimerEnabled()
			check("Certificate-renewal timer", ok, boolStr(ok, "enabled", "off — run 'rovunet update' to set it up"))
		}
	}

	// ── Orphaned Services ───────────────────────────────────
	allSvc := service.ListRovunetServices()
	knownSvc := map[string]bool{
		"rovunet-dnsrouter":       true,
		"rovunet-socks5":          true,
		"rovunet-warp":            true,
		"rovunet-iptables":        true,
		"rovunet-core-certs":      true,
		"rovunet-user-expiry":     true,
		"rovunet-geo-country":     true,
		"rovunet-coordinator":     true,
		"rovunet-telegram":        true,
		"rovunet-openvpn-preview": true,
		internetUnitPrefix:        true,
	}
	for _, c := range cores {
		knownSvc[coreinstall.ServiceName(c.Name)] = true
	}
	for _, t := range cfg.Tunnels {
		knownSvc[service.TunnelServiceName(t.Tag)] = true
	}
	var orphaned []string
	for _, svc := range allSvc {
		if !knownSvc[svc] {
			orphaned = append(orphaned, svc)
		}
	}
	if len(orphaned) > 0 {
		out.Print("")
		out.Print("  Orphaned Services")
		out.Print("  ─────────────────")
		for _, svc := range orphaned {
			info(svc, "service exists but not in config")
		}
	}

	// ── Summary ─────────────────────────────────────────────
	out.Print("")
	out.Print("  ────────────────────────────────────────")
	out.Print(fmt.Sprintf("  Results: %d passed, %d warnings, %d failed", pass, warn, fail))
	out.Print("")

	if fail > 0 {
		return fmt.Errorf("diagnostics found %d failed checks", fail)
	}
	return nil
}

// diagnosticCoreInventoryFinding makes missing managed cores visible without
// classifying an intentional custom installation as a broken service.
func diagnosticCoreInventoryFinding(count int, err error) (severity, detail string) {
	if err != nil {
		return "error", "cannot inspect managed cores: " + err.Error()
	}
	if count == 0 {
		return "warning", "none installed; only base tunnels are checked (custom setup may be intentional; complete setup is not verified)"
	}
	return "", ""
}

func diagnosticCoreExpectedActive(data []byte) (bool, string, error) {
	var st coreplan.State
	if e := json.Unmarshal(data, &st); e != nil {
		return false, "", e
	}
	if st.Disabled {
		return false, "disabled by administrator", nil
	}
	if st.Paused {
		return false, "paused: no eligible accounts", nil
	}
	return true, "", nil
}

func showRecentLogs(out actions.OutputWriter, svcName string) {
	// Upstream journals can contain credentials, URIs and query destinations.
	// A diagnostic summary must not silently copy them into a shareable report.
	out.Info("Inspect private service logs locally: journalctl -u " + svcName + ".service -n 10 --no-pager")
}

func checkFileExists(check func(string, bool, string), tag, label, path string) {
	_, err := os.Stat(path)
	check(fmt.Sprintf("[%s] %s", tag, label), err == nil,
		boolStr(err == nil, filepath.Base(path), "missing: "+path))
}

func boolStr(b bool, t, f string) string {
	if b {
		return t
	}
	return f
}

func isResolvedStubDisabled() bool {
	data, err := os.ReadFile("/etc/systemd/resolved.conf.d/rovunet-no-stub.conf")
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "DNSStubListener=no")
}

func isServiceEnabled(name string) bool {
	out, err := exec.Command("systemctl", "is-enabled", name+".service").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "enabled"
}

func isPortListening(port int, proto string) bool {
	if strings.Contains(proto, ",") {
		for _, part := range strings.Split(proto, ",") {
			if !isPortListening(port, strings.TrimSpace(part)) {
				return false
			}
		}
		return true
	}
	switch proto {
	case "tcp":
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 1e9)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	case "udp":
		// For UDP, check if we can bind — if we can, nothing is listening
		addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return false
		}
		conn, err := net.ListenUDP("udp", addr)
		if err != nil {
			// Can't bind = something is already listening = good
			return true
		}
		conn.Close()
		return false
	}
	return false
}

// ── WARP routing helpers ──────────────────────────────────────

// interfaceExists checks if a network interface exists and is up.
// WireGuard interfaces report state UNKNOWN (no physical link state),
// so we accept both UP and UNKNOWN in the flags/state line.
func interfaceExists(name string) bool {
	out, err := exec.Command("ip", "link", "show", "dev", name).Output()
	if err != nil {
		return false
	}
	// First line looks like: "N: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu ..."
	// or state field: "state UNKNOWN"
	first := strings.SplitN(string(out), "\n", 2)[0]
	return strings.Contains(first, ",UP") || strings.Contains(first, "state UNKNOWN")
}

// wgLatestHandshake returns the age of the most recent WireGuard handshake
// on wg0. Returns (age, true) if a handshake has occurred, or (0, false) if
// no handshake has ever completed.
func wgLatestHandshake() (time.Duration, bool) {
	out, err := exec.Command("wg", "show", "wg0", "latest-handshakes").Output()
	if err != nil {
		return 0, false
	}
	// Output format: "<peer-pubkey>\t<unix-timestamp>\n"
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) < 2 {
		return 0, false
	}
	ts, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || ts == 0 {
		return 0, false
	}
	return time.Since(time.Unix(ts, 0)), true
}

// routeTableHasDefault checks if a routing table has a default route.
func routeTableHasDefault(table int) bool {
	out, err := exec.Command("ip", "route", "show", "table", strconv.Itoa(table), "default").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) != ""
}

// listIPRules returns all ip rules pointing to a given table as raw text lines.
func listIPRules(table int) []string {
	out, err := exec.Command("ip", "rule", "show").Output()
	if err != nil {
		return nil
	}
	tableStr := fmt.Sprintf("lookup %d", table)
	var matches []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, tableStr) {
			matches = append(matches, line)
		}
	}
	return matches
}

// uidInRules checks if any rule line contains a uidrange matching the given uid.
func uidInRules(uid int, rules []string) bool {
	// Rules look like: "32765: from all uidrange 998-998 lookup 200"
	target := fmt.Sprintf("%d-%d", uid, uid)
	for _, r := range rules {
		if strings.Contains(r, target) {
			return true
		}
	}
	return false
}

// collectExpectedWarpUIDs returns a map of label→uid for all users that
// should have WARP routing rules.
func collectExpectedWarpUIDs(cfg *config.Config) map[string]int {
	uids := make(map[string]int)

	for _, u := range cfg.Users {
		if uid := lookupSystemUID(u.Username); uid > 0 {
			uids[u.Username] = uid
		}
	}
	if uid := lookupSystemUID(warp.SocksUser); uid > 0 {
		uids[warp.SocksUser] = uid
	}
	// rovunet-naive (Caddy) is intentionally NOT WARP-routed — see
	// warp.collectUserUIDs for the reason. Don't expect a rule for it.

	return uids
}

// lookupSystemUID returns the numeric UID for a system user, or -1 if not found.
func lookupSystemUID(username string) int {
	u, err := user.Lookup(username)
	if err != nil {
		return -1
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return -1
	}
	return uid
}

// portOwnerNote names the process that holds a local port, e.g. " (xray)",
// from `ss`. A UDP port is "listening" to isPortListening when anything holds
// it, so naming the holder shows whether it is the service we expect. It
// returns "" when ss is missing or the holder is hidden.
func portOwnerNote(port int, proto string) string {
	flag := "-ltnpH"
	if proto == "udp" {
		flag = "-lunpH"
	}
	out, err := exec.Command("ss", flag, fmt.Sprintf("sport = :%d", port)).Output()
	if err != nil {
		return ""
	}
	name := ownerFromSS(string(out))
	// ss shows the kernel's 15-character process name ("slipstream-serv");
	// the executable's own name is complete.
	if pid := pidFromSS(string(out)); pid > 0 && name != "" {
		if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
			if base := filepath.Base(strings.TrimSuffix(exe, " (deleted)")); base != "" && base != "." && base != "/" {
				return " (" + base + ")"
			}
		}
	}
	return name
}

// pidFromSS extracts the first pid from `ss -p` output, or 0.
func pidFromSS(out string) int {
	i := strings.Index(out, "pid=")
	if i < 0 {
		return 0
	}
	rest := out[i+4:]
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	n, _ := strconv.Atoi(rest[:j])
	return n
}

// ownerFromSS extracts the first process name from `ss -p` output.
func ownerFromSS(out string) string {
	const marker = `users:(("`
	i := strings.Index(out, marker)
	if i < 0 {
		return ""
	}
	rest := out[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j <= 0 {
		return ""
	}
	return " (" + rest[:j] + ")"
}
