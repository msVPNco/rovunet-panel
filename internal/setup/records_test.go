package setup

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

// TestRecordsFromPlanDNS: the DNS profile needs one delegation target and one
// NS record per tunnel hostname, with the A record first.
func TestRecordsFromPlanDNS(t *testing.T) {
	plan := &Plan{
		Tunnels: profileTunnels(ProfileDNS),
		Domains: deriveDomains("example.com", profileTunnels(ProfileDNS)),
	}
	records := RecordsFromPlan(plan, "203.0.113.10")
	if len(records) != 9 {
		t.Fatalf("got %d records, want 9: %#v", len(records), records)
	}
	if records[0].Kind != "A" || records[0].Name != "ns.example.com" || records[0].Value != "203.0.113.10" {
		t.Errorf("first record = %#v, want the ns A record", records[0])
	}
	ns := map[string]string{}
	for _, r := range records {
		if r.Kind == "NS" {
			ns[r.Name] = r.Value
		}
	}
	for _, name := range []string{"t.example.com", "ts.example.com", "s.example.com", "ss.example.com", "v.example.com", "vs.example.com", "r.example.com", "rs.example.com"} {
		if ns[name] != "ns.example.com" {
			t.Errorf("NS %s = %q, want ns.example.com", name, ns[name])
		}
	}
}

// TestRecordsFromPlanFull: the certificate host is grey, the CDN front is
// orange, and StunTLS has no record at all.
func TestRecordsFromPlanFull(t *testing.T) {
	plan := &Plan{
		Tunnels: profileTunnels(ProfileFull),
		Domains: deriveDomains("example.com", profileTunnels(ProfileFull)),
	}
	byName := map[string]Record{}
	for _, r := range RecordsFromPlan(plan, "203.0.113.10") {
		byName[string(r.Kind)+" "+r.Name] = r
	}
	if r := byName["A example.com"]; r.Proxied || r.Note == "" {
		t.Errorf("certificate host record = %#v, want not proxied", r)
	}
	if r := byName["A cdn.example.com"]; !r.Proxied {
		t.Errorf("CDN record = %#v, want proxied", r)
	}
	// stuntls has no domain, so no record may mention it
	for key := range byName {
		if strings.Contains(key, "stuntls") {
			t.Errorf("unexpected record %q", key)
		}
	}
}

// TestRecordsFromConfigSkipsFrontedVLESS: a VLESS tunnel carried by the
// NaiveProxy Caddy needs no record of its own.
func TestRecordsFromConfigSkipsFrontedVLESS(t *testing.T) {
	cfg := &config.Config{Tunnels: []config.TunnelConfig{
		{Transport: config.TransportNaive, Domain: "example.com", Naive: &config.NaiveConfig{Port: 443}},
		{Transport: config.TransportVLESS, Domain: "cdn.example.com", VLESS: &config.VLESSConfig{Front: "naive"}},
		{Transport: config.TransportStunTLS},
	}}
	records := RecordsFromConfig(cfg, "203.0.113.10")
	if len(records) != 1 || records[0].Name != "example.com" || records[0].Proxied {
		t.Fatalf("records = %#v, want only the certificate host", records)
	}
}

// TestDNSPlanJSON: the machine-readable plan keeps the schema and every field
// a script needs.
func TestDNSPlanJSON(t *testing.T) {
	records := []Record{
		{Kind: "A", Name: "ns.example.com", Value: "203.0.113.10"},
		{Kind: "NS", Name: "t.example.com", Value: "ns.example.com"},
	}
	data, err := DNSPlanJSON(records, "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema   int      `json:"schema"`
		ServerIP string   `json:"server_ip"`
		Records  []Record `json:"records"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != 1 || doc.ServerIP != "203.0.113.10" || len(doc.Records) != 2 || doc.Records[1].Kind != "NS" {
		t.Fatalf("unexpected document: %s", data)
	}
}

// TestCheckRecordsLooksUpOnce: two records with the same name and type cost a
// single lookup, which is what stops the "checks the same name dozens of
// times" behaviour.
func TestCheckRecordsLooksUpOnce(t *testing.T) {
	hostCalls := 0
	nsCalls := 0
	oldHost, oldNS := lookupHost, lookupNS
	defer func() { lookupHost, lookupNS = oldHost, oldNS }()
	lookupHost = func(ctx context.Context, name string) ([]string, error) {
		hostCalls++
		return []string{"203.0.113.10"}, nil
	}
	lookupNS = func(ctx context.Context, name string) ([]string, error) {
		nsCalls++
		return []string{"ns.example.com."}, nil
	}

	records := []Record{
		{Kind: "A", Name: "ns.example.com", Value: "203.0.113.10"},
		{Kind: "NS", Name: "t.example.com", Value: "ns.example.com"},
		{Kind: "NS", Name: "t.example.com", Value: "ns.example.com"},
	}
	results := CheckRecords(context.Background(), records, 4)
	for _, r := range results {
		if !r.OK {
			t.Errorf("%s %s not ok: %s", r.Record.Kind, r.Record.Name, r.Detail)
		}
	}
	if hostCalls != 1 || nsCalls != 1 {
		t.Errorf("lookups: host=%d ns=%d, want 1 each", hostCalls, nsCalls)
	}
}

// TestCheckRecordsMismatch: an A record that answers with another address is
// reported with the address it found, not silently accepted.
func TestCheckRecordsMismatch(t *testing.T) {
	oldHost := lookupHost
	defer func() { lookupHost = oldHost }()
	lookupHost = func(ctx context.Context, name string) ([]string, error) {
		return []string{"198.51.100.7"}, nil
	}
	records := []Record{{Kind: "A", Name: "example.com", Value: "203.0.113.10"}}
	res := CheckRecords(context.Background(), records, 1)
	if res[0].OK {
		t.Fatal("mismatched address reported as ready")
	}
	if !strings.Contains(res[0].Detail, "198.51.100.7") || !strings.Contains(res[0].Detail, "DNS only") {
		t.Errorf("detail = %q, want the found address and the proxy hint", res[0].Detail)
	}
	text, allOK := RenderCheck(res)
	if allOK || !strings.Contains(text, "[missing]") || !strings.Contains(text, "0 of 1") {
		t.Errorf("render = %q, allOK=%v", text, allOK)
	}
}

// TestCheckRecordsProxied: the CDN record is answered by Cloudflare, so its
// address is never the server's and must not be reported as missing.
func TestCheckRecordsProxied(t *testing.T) {
	oldHost := lookupHost
	defer func() { lookupHost = oldHost }()
	lookupHost = func(ctx context.Context, name string) ([]string, error) {
		return []string{"104.16.0.1"}, nil
	}
	records := []Record{{Kind: "A", Name: "cdn.example.com", Value: "203.0.113.10", Proxied: true}}
	res := CheckRecords(context.Background(), records, 1)
	if !res[0].OK {
		t.Fatalf("proxied CDN record reported as missing: %#v", res[0])
	}
}

// TestCheckRecordsUnknownAddress: before the public address is known, any
// answer proves the record exists and stays visible in the table.
func TestCheckRecordsUnknownAddress(t *testing.T) {
	oldHost := lookupHost
	defer func() { lookupHost = oldHost }()
	lookupHost = func(ctx context.Context, name string) ([]string, error) {
		return []string{"203.0.113.10"}, nil
	}
	records := []Record{{Kind: "A", Name: "ns.example.com"}}
	res := CheckRecords(context.Background(), records, 1)
	if !res[0].OK {
		t.Fatalf("record with unknown server address not accepted: %#v", res[0])
	}
	text, allOK := RenderCheck(res)
	if !allOK || !strings.Contains(text, "203.0.113.10") || !strings.Contains(text, "1 of 1") {
		t.Errorf("render = %q, allOK=%v", text, allOK)
	}
}
