package setup

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
)

// Record is one DNS record the operator must create. Value is the server's
// address for an A record and the delegation target for an NS record; it can
// be empty when the public address is not known yet.
type Record struct {
	Kind    string `json:"type"`
	Name    string `json:"name"`
	Value   string `json:"value,omitempty"`
	Proxied bool   `json:"proxied,omitempty"`
	Note    string `json:"note,omitempty"`
}

// hostPair is one tunnel hostname before it becomes a record.
type hostPair struct {
	transport string
	domain    string
}

// RecordsFromPlan builds the record list for a plan that has not been
// installed yet: this is what the preflight checks and the review show.
func RecordsFromPlan(plan *Plan, serverIP string) []Record {
	if plan == nil {
		return nil
	}
	var pairs []hostPair
	for _, t := range plan.Tunnels {
		for _, b := range t.Backends {
			if d := plan.Domains[domainKey(t.Transport, b)]; d != "" {
				pairs = append(pairs, hostPair{transport: t.Transport, domain: d})
			}
		}
	}
	return buildRecords(pairs, serverIP)
}

// RecordsFromConfig builds the record list of an installed server. It is what
// `rovunet dns-plan` and the end-of-install card use, so a server whose
// tunnels were added by hand still gets the same guidance.
func RecordsFromConfig(cfg *config.Config, serverIP string) []Record {
	if cfg == nil {
		return nil
	}
	var pairs []hostPair
	for _, t := range cfg.Tunnels {
		if t.Domain == "" || t.IsDirectTransport() {
			continue
		}
		// A VLESS tunnel carried by NaiveProxy uses that proxy's certificate
		// and hostname; it has no record of its own.
		if t.Transport == config.TransportVLESS && t.VLESS.Fronted() {
			continue
		}
		pairs = append(pairs, hostPair{transport: t.Transport, domain: t.Domain})
	}
	return buildRecords(pairs, serverIP)
}

// buildRecords turns tunnel hostnames into the smallest correct record set:
// one A record per delegation point, one NS record per DNS tunnel, and the
// HTTPS hostnames for the certificate and the CDN front.
func buildRecords(pairs []hostPair, serverIP string) []Record {
	var out []Record
	seen := make(map[string]bool)
	add := func(r Record) {
		key := r.Kind + "|" + r.Name + "|" + r.Value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, r)
	}
	bases := make(map[string]bool)
	for _, p := range pairs {
		switch p.transport {
		case config.TransportDNSTT, config.TransportSlipstream, config.TransportVayDNS, config.TransportSoar:
			base := config.ParentDomain(p.domain)
			bases[base] = true
			add(Record{Kind: "NS", Name: p.domain, Value: "ns." + base, Note: "DNS tunnel"})
		case config.TransportNaive:
			add(Record{Kind: "A", Name: p.domain, Value: serverIP, Note: "certificate host — DNS only (grey cloud)"})
		case config.TransportVLESS:
			add(Record{Kind: "A", Name: p.domain, Value: serverIP, Proxied: true, Note: "CDN front — Proxied (orange cloud)"})
		}
	}
	// The A record comes first because every NS record points at it.
	for base := range bases {
		add(Record{Kind: "A", Name: "ns." + base, Value: serverIP, Note: "delegation target — DNS only (grey cloud)"})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// RenderDNSPlan is the Cloudflare card: the record table plus the five steps
// that are easy to get wrong.
func RenderDNSPlan(records []Record) string {
	var b strings.Builder
	b.WriteString("  DNS records required\n")
	b.WriteString("  ─────────────────────────────────────────────────────────────\n")
	fmt.Fprintf(&b, "  %-4s %-30s %-28s %s\n", "TYPE", "NAME", "VALUE", "PROXY")
	for _, r := range records {
		proxy := "-"
		if r.Kind == "A" {
			if r.Proxied {
				proxy = "Proxied (orange)"
			} else {
				proxy = "DNS only (grey)"
			}
		}
		fmt.Fprintf(&b, "  %-4s %-30s %-28s %s\n", r.Kind, r.Name, valueOrServer(r.Value), proxy)
	}
	b.WriteString("  ─────────────────────────────────────────────────────────────\n")
	b.WriteString("  In Cloudflare → DNS → Records:\n")
	b.WriteString("    1. Create the A record for \"ns\" first; every NS record points at it.\n")
	b.WriteString("    2. Create each NS record with the full name as written, not just the label.\n")
	b.WriteString("    3. Keep the A record and every NS record grey (DNS only).\n")
	b.WriteString("       A proxied record answers from Cloudflare, so the tunnel never reaches this server.\n")
	b.WriteString("    4. Keep the certificate host grey too; Caddy cannot finish HTTP-01 behind the proxy.\n")
	b.WriteString("    5. Only the CDN front is orange (Proxied).\n")
	b.WriteString("  NS changes wait for the record's TTL; re-run \"rovunet dns-plan\" to check.\n")
	return b.String()
}

func valueOrServer(v string) string {
	if v == "" {
		return "<this server's IP>"
	}
	return v
}

// DNSPlanJSON is the machine-readable form of the same plan.
func DNSPlanJSON(records []Record, serverIP string) ([]byte, error) {
	doc := struct {
		Schema   int      `json:"schema"`
		ServerIP string   `json:"server_ip,omitempty"`
		Records  []Record `json:"records"`
	}{Schema: 1, ServerIP: serverIP, Records: records}
	if doc.Records == nil {
		doc.Records = []Record{}
	}
	return json.MarshalIndent(doc, "", "  ")
}

// WriteReports saves both forms next to the panel configuration, 0600, so an
// operator who lost the terminal can print the plan again with setup-report.
func WriteReports(records []Record, serverIP, dir string) (reportPath, jsonPath string, err error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", "", err
	}
	reportPath = filepath.Join(dir, "setup-report.txt")
	jsonPath = filepath.Join(dir, "dns-plan.json")
	data, err := DNSPlanJSON(records, serverIP)
	if err != nil {
		return "", "", err
	}
	header := "Rovunet setup report\n\n" + RenderDNSPlan(records) + "\n"
	if err := safefile.Write(reportPath, []byte(header), 0o600); err != nil {
		return "", "", err
	}
	if err := safefile.Write(jsonPath, data, 0o600); err != nil {
		return "", "", err
	}
	return reportPath, jsonPath, nil
}
