package handlers

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/clientcfg"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/dnsrouter"
	"github.com/msVPNco/rovunet-panel/internal/i18n"
	"github.com/msVPNco/rovunet-panel/internal/openvpn"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
	"github.com/msVPNco/rovunet-panel/internal/setup"
	"github.com/msVPNco/rovunet-panel/internal/status"
	"golang.org/x/term"
)

type doctorLevel int

const (
	levelOK doctorLevel = iota
	levelWarn
	levelFail
)

// doctorCheck is one row of the doctor table. Fix names a safe, automatic
// repair; an empty fix means the operator has to act.
type doctorCheck struct {
	Label  string
	Detail string
	Level  doctorLevel
	Fix    string
}

// doctorDeps keeps the checks testable: every outside world call is injected.
type doctorDeps struct {
	port         func(int, string) bool
	userExists   func(string) (bool, error)
	stubDisabled func() bool
	dns          func([]setup.Record) []setup.CheckResult
	serverIP     func() string
}

func defaultDoctorDeps(cfg *config.Config) doctorDeps {
	return doctorDeps{
		port:         isPortListening,
		userExists:   systemUserExists,
		stubDisabled: isResolvedStubDisabled,
		dns: func(records []setup.Record) []setup.CheckResult {
			return setup.CheckRecords(context.Background(), records, 6)
		},
		serverIP: func() string {
			ip, public := clientcfg.ServerAddress(cfg)
			if !public {
				return ""
			}
			return ip
		},
	}
}

func systemUserExists(name string) (bool, error) {
	// A missing account is reported by the lookup error; the boolean tells
	// the doctor whether the install step ran.
	if _, err := user.Lookup(name); err != nil {
		return false, err
	}
	return true, nil
}

// doctorChecks builds the table. It only reads; applying fixes is separate.
func doctorChecks(cfg *config.Config, snap status.Snapshot, deps doctorDeps) []doctorCheck {
	var checks []doctorCheck
	add := func(label string, level doctorLevel, detail, fix string) {
		checks = append(checks, doctorCheck{Label: label, Detail: detail, Level: level, Fix: fix})
	}

	if deps.userExists != nil {
		if ok, _ := deps.userExists(config.SystemUser); ok {
			add("system user "+config.SystemUser, levelOK, "exists", "")
		} else {
			add("system user "+config.SystemUser, levelFail, "missing — run: sudo rovunet install", "")
		}
	}

	if len(cfg.Tunnels) == 0 {
		add("tunnels", levelWarn, "none configured — run: sudo rovunet install", "")
	}
	for _, t := range snap.Tunnels {
		if !t.Managed {
			continue
		}
		if t.Active {
			add("service "+t.Tag, levelOK, "active", "")
		} else {
			add("service "+t.Tag, levelFail, "not active — start: sudo rovunet tunnel start "+t.Tag, "")
		}
	}

	if snap.RouterNeeded {
		switch {
		case snap.RouterActive:
			add("dns router", levelOK, "active", "")
		default:
			add("dns router", levelFail, "not active", "dnsrouter")
		}
		if deps.stubDisabled != nil && !deps.stubDisabled() {
			add("systemd-resolved stub", levelFail, "still holds port 53 — run: sudo rovunet install", "")
		}
		if deps.port != nil && !deps.port(53, "udp") {
			add("port 53/udp", levelFail, "not listening", "dnsrouter")
		}
	}

	if deps.port != nil {
		var broken []string
		total := 0
		for _, t := range cfg.Tunnels {
			port, proto := t.Port, ""
			switch {
			case t.IsDNSTunnel() && t.Port > 0:
				proto = "udp"
			case t.Naive != nil && t.Naive.Port > 0:
				port, proto = t.Naive.Port, "tcp"
			case t.VLESS != nil && t.VLESS.Port > 0:
				port, proto = t.VLESS.Port, "tcp"
			case t.StunTLS != nil && !t.StunTLS.Fronted() && t.StunTLS.Port > 0:
				port, proto = t.StunTLS.Port, "tcp"
			}
			if proto == "" {
				continue
			}
			total++
			if !deps.port(port, proto) {
				broken = append(broken, fmt.Sprintf("%s %d/%s", t.Tag, port, proto))
			}
		}
		switch {
		case total == 0:
		case len(broken) == 0:
			add("tunnel ports", levelOK, fmt.Sprintf("%d listening", total), "")
		default:
			add("tunnel ports", levelFail, "not listening: "+strings.Join(broken, ", "), "")
		}
	}

	for _, c := range snap.Certs {
		host := c.Host
		if host == "" {
			host = "certificate"
		}
		switch {
		case c.Missing:
			add("cert "+host, levelWarn, "not issued yet — check the DNS record, then: sudo rovunet certificates", "")
		case c.DaysLeft < 0:
			add("cert "+host, levelFail, "EXPIRED — run: sudo rovunet certificates recover", "")
		case c.DaysLeft < 14:
			add("cert "+host, levelWarn, fmt.Sprintf("expires in %d days", c.DaysLeft), "")
		default:
			add("cert "+host, levelOK, fmt.Sprintf("%d days left", c.DaysLeft), "")
		}
	}

	if snap.ExpiredUsers > 0 {
		add("users", levelWarn, fmt.Sprintf("%d expired — remove or renew: sudo rovunet users", snap.ExpiredUsers), "")
	}

	if deps.dns != nil && deps.serverIP != nil {
		records := setup.RecordsFromConfig(cfg, deps.serverIP())
		if len(records) > 0 {
			missing := 0
			for _, r := range deps.dns(records) {
				if !r.OK {
					missing++
				}
			}
			if missing == 0 {
				add("dns records", levelOK, fmt.Sprintf("%d ready", len(records)), "")
			} else {
				add("dns records", levelWarn, fmt.Sprintf("%d of %d missing — sudo rovunet dns-plan", missing, len(records)), "")
			}
		}
	}
	return checks
}

// renderDoctor returns the table and the counts the summary needs.
func renderDoctor(checks []doctorCheck) (string, int, int, int) {
	var b strings.Builder
	ok, warn, fail := 0, 0, 0
	b.WriteString("  ── " + i18n.T(i18n.DoctorTitle) + " ────────────────────────────────────────\n")
	for _, c := range checks {
		mark := "[ok]  "
		switch c.Level {
		case levelWarn:
			mark = "[warn]"
			warn++
		case levelFail:
			mark = "[fail]"
			fail++
		default:
			ok++
		}
		fmt.Fprintf(&b, "  %s %-34s %s\n", mark, c.Label, c.Detail)
	}
	b.WriteString("  ─────────────────────────────────────────────────────────────\n")
	if fail == 0 && warn == 0 {
		b.WriteString("  " + i18n.T(i18n.DoctorHealthy) + "\n")
	} else {
		fmt.Fprintf(&b, "  %d %s, %d %s, %d %s\n",
			fail, i18n.T(i18n.DoctorFail), warn, i18n.T(i18n.DoctorWarn), ok, i18n.T(i18n.DoctorOK))
	}
	return b.String(), ok, warn, fail
}

// fixIDs lists the unique safe fixes the failed checks offer.
func fixIDs(checks []doctorCheck) []string {
	seen := make(map[string]bool)
	var out []string
	for _, c := range checks {
		if c.Level != levelFail || c.Fix == "" || seen[c.Fix] {
			continue
		}
		seen[c.Fix] = true
		out = append(out, c.Fix)
	}
	return out
}

// applyDoctorFixes runs the small set of repairs that are safe by
// construction: recreating the DNS router unit and restarting it.
func applyDoctorFixes(fixes []string, out actions.OutputWriter) {
	for _, fix := range fixes {
		switch fix {
		case "dnsrouter":
			if err := dnsrouter.CreateRouterService(); err != nil {
				out.Warning("DNS router unit could not be written: " + err.Error())
				continue
			}
			if err := dnsrouter.RestartRouterService(); err != nil {
				out.Warning("DNS router could not be started: " + err.Error())
				continue
			}
			out.Success("DNS router recreated and started")
		}
	}
}

func handleSystemDoctor(ctx *actions.Context) error {
	cfg, _ := ctx.Config.(*config.Config)
	if cfg == nil {
		cfg = config.Default()
	}
	out := ctx.Output
	now := time.Now()
	checks := doctorChecks(cfg, status.Collect(cfg, now), defaultDoctorDeps(cfg))
	for i := range cfg.Users {
		if !openVPNDeliveryEligible(cfg, &cfg.Users[i]) {
			continue
		}
		store := openvpn.Store{Dir: openVPNDir, Config: cfg.Path()}
		wan, stateErr := store.AutomaticInterface()
		ep, endpointErr := store.Endpoint()
		row := doctorCheck{Label: "OpenVPN", Detail: "setup or repair pending", Level: levelFail, Fix: "openvpn"}
		if stateErr == nil && endpointErr == nil {
			unit, err := readOpenVPNUnit(internetUnitPrefix + wan + ".service")
			if err == nil && unit.active && openVPNListening(unit.pid, ep.Port) {
				row = doctorCheck{Label: "OpenVPN", Detail: "TCP listener, TUN and NAT ready", Level: levelOK}
			}
		}
		checks = append(checks, row)
		break
	}
	text, _, _, _ := renderDoctor(checks)
	out.Print("")
	out.Print(text)

	fixes := fixIDs(checks)
	if len(fixes) == 0 {
		return nil
	}
	apply := ctx.GetArg("fix") == "true"
	if !apply && term.IsTerminal(int(os.Stdin.Fd())) {
		yes, err := prompt.ConfirmYes(i18n.T(i18n.DoctorApply))
		if err != nil {
			return err
		}
		apply = yes
	}
	if !apply {
		out.Info("Safe fixes available: " + strings.Join(fixes, ", ") + " (run with --fix)")
		return nil
	}
	applyDoctorFixes(fixes, out)
	for _, fix := range fixes {
		if fix == "openvpn" {
			return automaticOpenVPN(cfg, out)
		}
	}
	return nil
}
