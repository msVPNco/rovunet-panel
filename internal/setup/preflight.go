package setup

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// lookupHost and lookupNS are variables so tests can answer without a
// network. Production uses the system resolver.
var (
	lookupHost = func(ctx context.Context, name string) ([]string, error) {
		return net.DefaultResolver.LookupHost(ctx, name)
	}
	lookupNS = func(ctx context.Context, name string) ([]string, error) {
		servers, err := net.DefaultResolver.LookupNS(ctx, name)
		if err != nil {
			return nil, err
		}
		hosts := make([]string, 0, len(servers))
		for _, s := range servers {
			hosts = append(hosts, s.Host)
		}
		return hosts, nil
	}
)

// CheckResult is the outcome of one record.
type CheckResult struct {
	Record Record
	Got    []string
	OK     bool
	Detail string
}

// CheckRecords resolves every record once. Records that share a name and type
// are looked up a single time even when several tunnels need them, which is
// the whole point: the installer used to ask and check per tunnel.
func CheckRecords(ctx context.Context, records []Record, concurrency int) []CheckResult {
	if concurrency <= 0 {
		concurrency = 8
	}
	type key struct{ kind, name string }
	unique := make(map[key][]int)
	order := make([]key, 0, len(records))
	for i, r := range records {
		k := key{kind: r.Kind, name: r.Name}
		if _, ok := unique[k]; !ok {
			order = append(order, k)
		}
		unique[k] = append(unique[k], i)
	}

	results := make([]CheckResult, len(records))
	found := make(map[key]CheckResult, len(order))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for _, k := range order {
		wg.Add(1)
		go func(k key) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := records[unique[k][0]]
			res := checkOne(ctx, r)
			mu.Lock()
			found[k] = res
			mu.Unlock()
		}(k)
	}
	wg.Wait()

	for i, r := range records {
		res, ok := found[key{kind: r.Kind, name: r.Name}]
		if !ok {
			res = CheckResult{Record: r, Detail: "not checked"}
		}
		res.Record = r
		results[i] = res
	}
	return results
}

func checkOne(ctx context.Context, r Record) CheckResult {
	res := CheckResult{Record: r}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	switch r.Kind {
	case "NS":
		names, err := lookupNS(cctx, r.Name)
		if err != nil || len(names) == 0 {
			res.Detail = "not delegated"
			return res
		}
		res.Got = trimDots(names)
		want := strings.TrimSuffix(strings.ToLower(r.Value), ".")
		for _, got := range res.Got {
			if strings.EqualFold(got, want) {
				res.OK = true
				return res
			}
		}
		res.Detail = "delegated to " + strings.Join(res.Got, ", ")
		return res
	case "A":
		addrs, err := lookupHost(cctx, r.Name)
		if err != nil || len(addrs) == 0 {
			res.Detail = "no address"
			return res
		}
		res.Got = addrs
		if r.Value == "" || r.Proxied {
			// Either the server's public address is unknown, or the record is
			// meant to be answered by the CDN proxy instead of this server.
			// Any address proves the record exists.
			res.OK = true
			return res
		}
		for _, got := range addrs {
			if got == r.Value {
				res.OK = true
				return res
			}
		}
		res.Detail = "resolves to " + strings.Join(addrs, ", ")
		if !r.Proxied {
			res.Detail += " — if that is a proxy address, switch the record to DNS only"
		}
		return res
	}
	res.Detail = "unknown record type"
	return res
}

func trimDots(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.TrimSuffix(s, ".")
	}
	return out
}

// RenderCheck prints the one table the operator acts on, and reports whether
// every record is ready.
func RenderCheck(results []CheckResult) (string, bool) {
	var b strings.Builder
	allOK := true
	ready := 0
	b.WriteString("  ── DNS preflight ──────────────────────────────────────────────\n")
	for _, r := range results {
		mark := "[ok]     "
		if !r.OK {
			mark = "[missing]"
			allOK = false
		} else {
			ready++
		}
		want := r.Record.Value
		if r.Record.Kind == "A" {
			want = valueOrServer(want)
		}
		line := fmt.Sprintf("  %s %-4s %-30s → %-28s", mark, r.Record.Kind, r.Record.Name, want)
		if r.OK {
			if len(r.Got) > 0 {
				line += " " + strings.Join(r.Got, ", ")
			}
		} else if r.Detail != "" {
			line += " " + r.Detail
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	b.WriteString("  ──────────────────────────────────────────────────────────────\n")
	fmt.Fprintf(&b, "  %d of %d records are ready.\n", ready, len(results))
	if !allOK {
		b.WriteString("  Create the missing ones in Cloudflare (DNS only for A/NS), then check again:\n")
		b.WriteString("    sudo rovunet dns-plan          show the exact table\n")
		b.WriteString("    sudo rovunet install --wait 300  re-check while DNS propagates\n")
	}
	return b.String(), allOK
}
