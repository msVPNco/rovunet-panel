package handlers

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestFirstAliasCancellationDoesNotRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var dials atomic.Int32
	client := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		cancel()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}}}
	if _, err := firstAlias(ctx, client, "https://127.0.0.1/"); err == nil || dials.Load() != 1 {
		t.Fatal("cancellation ignored")
	}
}

func TestProbeAliasesStartup(t *testing.T) {
	isolatedSubscriptions(t)
	if err := os.MkdirAll(publicDir(), 0700); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("a", 32)
	for _, suffix := range aliasSuffixes {
		if err := os.WriteFile(filepath.Join(publicDir(), token+suffix), []byte("expected"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		fault    error
		status   int
		body     string
		cache    string
		attempts int32
		ok       bool
	}{
		{"starting", syscall.ECONNREFUSED, 200, "expected", "no-store", 2, true},
		{"bad-certificate", x509.UnknownAuthorityError{}, 200, "expected", "no-store", 1, false},
		{"timeout", context.DeadlineExceeded, 200, "expected", "no-store", 1, false},
		{"redirect", nil, 302, "expected", "no-store", 1, false},
		{"unauthorized", nil, 403, "expected", "no-store", 1, false},
		{"cache", nil, 200, "expected", "public", 1, false},
		{"mismatch", nil, 200, "wrong", "no-store", 1, false},
		{"refused-then-mismatch", syscall.ECONNREFUSED, 200, "wrong", "no-store", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dials, requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Cache-Control", tc.cache)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			client := srv.Client()
			client.Timeout = 4 * time.Second
			tr := client.Transport.(*http.Transport)
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) == 1 && tc.fault != nil {
					return nil, &net.OpError{Op: "dial", Net: network, Err: tc.fault}
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
			err := probeAliases(client, srv.URL, token)
			if (err == nil) != tc.ok || dials.Load() != tc.attempts || tc.ok && requests.Load() != int32(len(aliasSuffixes)) {
				t.Fatalf("unexpected verification result %v, dials=%d, requests=%d", err, dials.Load(), requests.Load())
			}
			if err != nil && (strings.Contains(err.Error(), token) || errors.Is(err, tc.fault)) {
				t.Fatal("unredacted probe error")
			}
		})
	}
}
