// Package setup turns a few operator answers into a concrete installation
// plan: which transports and backends are created, which hostnames they use,
// and which defaults the installer should apply without asking.
//
// The installer used to ask every one of those values per tunnel (about
// twenty questions, ten of them domains). A plan answers them once, from one
// base domain, and `rovunet install --profile manual` keeps the old
// per-value behaviour for anyone who wants it.
package setup

import (
	"errors"
	"fmt"
	"strings"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
	"github.com/msVPNco/rovunet-panel/internal/system"
)

// ErrCancelled is returned when the operator declines the review screen.
var ErrCancelled = errors.New("setup cancelled")

// Profile is the shape of the installation the operator chose.
type Profile string

const (
	// ProfileFull is the complete setup: both DNS backends, every transport
	// and all managed protocol cores.
	ProfileFull Profile = "full"
	// ProfileFast is the smallest setup that still gives a usable account:
	// NaiveProxy, one DNS tunnel, VLESS behind the CDN and one REALITY core.
	ProfileFast Profile = "fast"
	// ProfileDNS installs only the DNS-tunnelling transports.
	ProfileDNS Profile = "dns"
	// ProfileManual keeps the old behaviour: pick transports and answer
	// every value yourself. Collect returns no plan for it.
	ProfileManual Profile = "manual"
)

// Title is the human name of a profile.
func (p Profile) Title() string {
	switch p {
	case ProfileFull:
		return "full — both DNS backends and every protocol core"
	case ProfileFast:
		return "fast — one domain, fewest moving parts"
	case ProfileDNS:
		return "DNS only — DNSTT, Slipstream, VayDNS and Soar"
	case ProfileManual:
		return "manual — pick transports yourself"
	}
	return string(p)
}

// Tunnel is one transport and the backends created for it.
type Tunnel struct {
	Transport string
	Backends  []string
}

// Plan is the whole installation decided up front. Every field has a safe
// default, so the installer never has to ask for it again.
type Plan struct {
	Profile    Profile
	BaseDomain string

	// Domains maps a transport and backend to its hostname. DNS tunnels and
	// the CDN front get a derived subdomain; NaiveProxy uses the base domain
	// and self-signed transports have none.
	Domains map[string]string

	Tunnels []Tunnel
	// Cores lists Xray protocols to install after the account exists. The
	// full profile leaves this empty because the complete setup installs its
	// own managed cores.
	Cores []string

	MTU        int
	RecordType string
	NaiveEmail string
	DecoyURL   string

	// StunTLSPort is 0 when the installer should pick a free port itself.
	StunTLSPort int
	// SoarAllowPorts is empty for soar-server's own default (80,443).
	SoarAllowPorts string

	// Warp is the WARP outbound choice. Off unless the config already has it.
	Warp bool

	CreateUser bool
	Username   string
	Password   string
}

// domainKey identifies one hostname slot. A transport that serves a single
// backend still gets a key, so lookups never depend on how the caller spells
// "both".
func domainKey(transport, backend string) string {
	return transport + "|" + backend
}

// TransportList returns the distinct transports in creation order.
func (p *Plan) TransportList() []string {
	if p == nil {
		return nil
	}
	seen := make(map[string]bool, len(p.Tunnels))
	var out []string
	for _, t := range p.Tunnels {
		if !seen[t.Transport] {
			seen[t.Transport] = true
			out = append(out, t.Transport)
		}
	}
	return out
}

// BackendsFor returns the backends planned for a transport, nil if it is not
// part of this plan.
func (p *Plan) BackendsFor(transport string) []string {
	if p == nil {
		return nil
	}
	for _, t := range p.Tunnels {
		if t.Transport == transport {
			return t.Backends
		}
	}
	return nil
}

// Has reports whether the transport is part of the plan.
func (p *Plan) Has(transport string) bool {
	return len(p.BackendsFor(transport)) > 0
}

// DomainFor returns the hostname of one transport/backend pair, falling back
// to any hostname the transport has.
func (p *Plan) DomainFor(transport, backend string) string {
	if p == nil {
		return ""
	}
	if d, ok := p.Domains[domainKey(transport, backend)]; ok {
		return d
	}
	return p.DomainForTransport(transport)
}

// DomainForTransport returns the first hostname of a transport. Installer
// call sites that only know the transport use it; the backend-specific
// hostname is applied a few lines later.
func (p *Plan) DomainForTransport(transport string) string {
	if p == nil {
		return ""
	}
	for _, t := range p.Tunnels {
		if t.Transport != transport {
			continue
		}
		for _, b := range t.Backends {
			if d := p.Domains[domainKey(transport, b)]; d != "" {
				return d
			}
		}
	}
	return ""
}

// TunnelCount is how many tunnels the plan creates.
func (p *Plan) TunnelCount() int {
	n := 0
	for _, t := range p.Tunnels {
		n += len(t.Backends)
	}
	return n
}

// Collect asks the three questions and returns the plan. A nil plan with a
// nil error means the operator chose the manual wizard.
func Collect(cfg *config.Config, out actions.OutputWriter, args map[string]string) (*Plan, error) {
	profile, err := chooseProfile(out, args)
	if err != nil {
		return nil, err
	}
	if profile == ProfileManual {
		return nil, nil
	}

	base, err := chooseBaseDomain(out, args)
	if err != nil {
		return nil, err
	}

	plan := &Plan{
		Profile:        profile,
		BaseDomain:     base,
		Tunnels:        profileTunnels(profile),
		Cores:          profileCores(profile),
		MTU:            config.DefaultMTU,
		RecordType:     config.VayDNSRecordTypeTXT,
		NaiveEmail:     "admin@" + base,
		StunTLSPort:    0,
		SoarAllowPorts: "",
		Warp:           cfg != nil && cfg.Warp.Enabled,
	}
	plan.DecoyURL = config.RandomDecoyURL()
	plan.Domains = deriveDomains(base, plan.Tunnels)

	// A dry run prints the plan and exits; it must never wait for an answer.
	// The account is part of the install, not of the DNS plan, so there is
	// nothing to ask here.
	if args["print-plan"] != "true" {
		if err := chooseAccount(plan, cfg, out, args); err != nil {
			return nil, err
		}
	}

	printReview(plan, out, cfg)
	if args["yes"] == "true" || args["print-plan"] == "true" {
		return plan, nil
	}
	ok, err := prompt.ConfirmYes("Create this setup?")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrCancelled
	}
	return plan, nil
}

// chooseProfile reads --profile or asks the one question that decides how
// much gets installed.
func chooseProfile(out actions.OutputWriter, args map[string]string) (Profile, error) {
	if raw := strings.TrimSpace(strings.ToLower(args["profile"])); raw != "" {
		switch Profile(raw) {
		case ProfileFull, ProfileFast, ProfileDNS, ProfileManual:
			return Profile(raw), nil
		default:
			return "", fmt.Errorf("unknown profile %q: use full, fast, dns or manual", raw)
		}
	}

	out.Print("")
	out.Print("  What kind of server do you want?")
	choice, err := prompt.Select("Install profile", []actions.SelectOption{
		{Value: string(ProfileFull), Label: "Full — both DNS backends and every protocol core (30 profiles, recommended)"},
		{Value: string(ProfileFast), Label: "Fast — one domain, fewest moving parts (NaiveProxy + DNSTT + VLESS + REALITY)"},
		{Value: string(ProfileDNS), Label: "DNS only — DNSTT, Slipstream, VayDNS and Soar"},
		{Value: string(ProfileManual), Label: "Manual — pick transports and answer every value yourself"},
	})
	if err != nil {
		return "", err
	}
	return Profile(choice), nil
}

// chooseBaseDomain reads --domain or asks for the one domain every hostname
// is derived from.
func chooseBaseDomain(out actions.OutputWriter, args map[string]string) (string, error) {
	domain := strings.TrimSpace(args["domain"])
	if domain == "" {
		out.Print("")
		out.Print("  Every hostname is derived from one domain, for example:")
		out.Print("    ns.example.com   A  → this server")
		out.Print("    t.example.com    NS → ns.example.com")
		out.Print("    cdn.example.com  A  → this server, proxied by Cloudflare")
		var err error
		domain, err = prompt.String("Base domain (e.g. example.com)", "")
		if err != nil {
			return "", err
		}
	}
	domain = NormalizeDomain(domain)
	if err := ValidateBaseDomain(domain); err != nil {
		return "", err
	}
	return domain, nil
}

// chooseAccount picks the first account up front. Creating it before the
// tunnels means NaiveProxy is born with its credentials instead of being
// rebuilt and restarted after the tunnels exist.
func chooseAccount(plan *Plan, cfg *config.Config, out actions.OutputWriter, args map[string]string) error {
	if cfg != nil && len(cfg.Users) > 0 {
		plan.CreateUser = false
		plan.Username = cfg.Users[0].Username
		out.Print("")
		out.Info(fmt.Sprintf("Existing account %q will serve the new tunnels", plan.Username))
		return nil
	}

	// An unattended run (--yes, the one-line installer) must not wait for an
	// answer, so it takes the default account instead of prompting.
	auto := args["yes"] == "true"

	username := strings.TrimSpace(args["user"])
	if username == "" && auto {
		username = defaultUsername(cfg)
	}
	if username == "" {
		var err error
		username, err = prompt.String("Username", "user1")
		if err != nil {
			return err
		}
	}
	if err := config.ValidateUsername(username); err != nil {
		return err
	}
	if cfg != nil && cfg.GetUser(username) != nil {
		return fmt.Errorf("account %q already exists", username)
	}
	if system.UserExists(username) {
		return fmt.Errorf("a Linux account named %q already exists; choose another name (its password was not changed)", username)
	}

	password := args["password"]
	if password == "" && !auto {
		var err error
		password, err = prompt.Password("Password (leave blank to generate)")
		if err != nil {
			return err
		}
	}
	if password == "" {
		password = system.GeneratePassword(16)
		out.Info("Generated password: " + password)
	} else if err := config.ValidatePassword(password); err != nil {
		return err
	}

	plan.CreateUser = true
	plan.Username = username
	plan.Password = password
	return nil
}

// defaultUsername is the account an unattended install creates: user1, or the
// first free number after it, so a second run never collides silently.
func defaultUsername(cfg *config.Config) string {
	for i := 1; i <= 99; i++ {
		name := fmt.Sprintf("user%d", i)
		if cfg != nil && cfg.GetUser(name) != nil {
			continue
		}
		if system.UserExists(name) {
			continue
		}
		return name
	}
	return "user1"
}

// printReview shows exactly what will be created before anything runs.
func printReview(plan *Plan, out actions.OutputWriter, cfg *config.Config) {
	out.Print("")
	out.Print("  ── Review ──────────────────────────────────────────")
	out.Print("")
	out.Print("    Profile : " + plan.Profile.Title())
	out.Print("    Domain  : " + plan.BaseDomain)
	out.Print(fmt.Sprintf("    Tunnels : %d", plan.TunnelCount()))
	if len(plan.Cores) > 0 {
		out.Print("    Cores   : " + strings.Join(plan.Cores, ", "))
	} else if plan.Profile == ProfileFull {
		out.Print("    Cores   : all managed protocol cores")
	}
	out.Print("    Hostnames:")
	for _, t := range plan.Tunnels {
		for _, b := range t.Backends {
			host := plan.Domains[domainKey(t.Transport, b)]
			role := t.Transport
			if len(t.Backends) > 1 {
				role = t.Transport + "/" + b
			}
			if host == "" {
				host = "(no domain)"
			}
			out.Print(fmt.Sprintf("      %-16s %s", role, host))
		}
	}
	switch {
	case plan.CreateUser:
		out.Print("    Account : " + plan.Username)
	case plan.Username != "":
		out.Print("    Account : keeping " + plan.Username)
	default:
		// A dry run does not ask for the account; the install does.
		out.Print("    Account : asked during the install")
	}
	warp := "off"
	if plan.Warp {
		warp = "kept on"
	}
	out.Print("    WARP    : " + warp)
	out.Print("")
	out.Print("  ────────────────────────────────────────────────────")
}

// profileTunnels is the transport/backend matrix of each profile. Order is
// stable so reviews and summaries read the same every time.
func profileTunnels(p Profile) []Tunnel {
	socks, ssh, direct := config.BackendSOCKS, config.BackendSSH, config.BackendDirect
	switch p {
	case ProfileFull:
		return []Tunnel{
			{config.TransportDNSTT, []string{socks, ssh}},
			{config.TransportSlipstream, []string{socks, ssh}},
			{config.TransportVayDNS, []string{socks, ssh}},
			{config.TransportSoar, []string{direct, ssh}},
			{config.TransportNaive, []string{socks}},
			{config.TransportStunTLS, []string{ssh}},
			{config.TransportVLESS, []string{direct}},
			{config.TransportSSH, []string{ssh}},
		}
	case ProfileFast:
		// DNSTT on SOCKS only: NaiveProxy already serves SSH clients from
		// the same Caddy, and REALITY needs no domain at all.
		return []Tunnel{
			{config.TransportDNSTT, []string{socks}},
			{config.TransportNaive, []string{socks}},
			{config.TransportVLESS, []string{direct}},
		}
	case ProfileDNS:
		return []Tunnel{
			{config.TransportDNSTT, []string{socks, ssh}},
			{config.TransportSlipstream, []string{socks, ssh}},
			{config.TransportVayDNS, []string{socks, ssh}},
			{config.TransportSoar, []string{direct, ssh}},
		}
	}
	return nil
}

// profileCores lists the Xray protocols installed after the account exists.
// The full profile uses the complete-setup pass instead.
func profileCores(p Profile) []string {
	switch p {
	case ProfileFast:
		// REALITY is the one fast path that needs no domain and no
		// certificate, so the server stays reachable before DNS is ready.
		return []string{"reality"}
	}
	return nil
}

// deriveHostnames is the naming table of one base domain.
func deriveHostnames(base string) map[string]string {
	prefix := func(p string) string { return p + "." + base }
	return map[string]string{
		domainKey(config.TransportDNSTT, config.BackendSOCKS):      prefix("t"),
		domainKey(config.TransportDNSTT, config.BackendSSH):        prefix("ts"),
		domainKey(config.TransportSlipstream, config.BackendSOCKS): prefix("s"),
		domainKey(config.TransportSlipstream, config.BackendSSH):   prefix("ss"),
		domainKey(config.TransportVayDNS, config.BackendSOCKS):     prefix("v"),
		domainKey(config.TransportVayDNS, config.BackendSSH):       prefix("vs"),
		domainKey(config.TransportSoar, config.BackendDirect):      prefix("r"),
		domainKey(config.TransportSoar, config.BackendSSH):         prefix("rs"),
		domainKey(config.TransportNaive, config.BackendSOCKS):      base,
		domainKey(config.TransportVLESS, config.BackendDirect):     prefix("cdn"),
	}
}

// deriveDomains keeps only the hostnames this plan actually uses.
func deriveDomains(base string, tunnels []Tunnel) map[string]string {
	all := deriveHostnames(base)
	out := make(map[string]string)
	for _, t := range tunnels {
		for _, b := range t.Backends {
			if host, ok := all[domainKey(t.Transport, b)]; ok {
				out[domainKey(t.Transport, b)] = host
			}
		}
	}
	return out
}

// NormalizeDomain lowercases a domain and drops a trailing root dot.
func NormalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

// ValidateBaseDomain rejects anything that cannot become a hostname. It does
// not require the domain to resolve: DNS records are created by the operator
// after the install, and the installer must not block on propagation.
func ValidateBaseDomain(domain string) error {
	if domain == "" {
		return errors.New("a base domain is required")
	}
	if strings.ContainsAny(domain, " /:@?#") {
		return fmt.Errorf("%q is not a domain: give the name only, e.g. example.com", domain)
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%q is not a domain: include the public suffix, e.g. example.com", domain)
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("%q is not a valid domain", domain)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("%q is not a valid domain: a label cannot start or end with '-'", domain)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				return fmt.Errorf("%q is not a valid domain: use letters, digits and '-'", domain)
			}
		}
	}
	return nil
}
