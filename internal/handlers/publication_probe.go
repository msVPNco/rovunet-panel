package handlers

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const publicationProbeTimeout = 4 * time.Second

var probePublished = func(host, token string) error {
	client := http.Client{Timeout: publicationProbeTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return probeAliases(&client, "https://"+host, token)
}

// A newly started front may be active before it binds its HTTPS socket.
// Retry only a refused initial dial, within the original request budget.
// Never retry a TLS failure, an HTTP response or a later alias.
func firstAlias(ctx context.Context, client *http.Client, target string) (*http.Response, error) {
	for delay := 100 * time.Millisecond; ; delay *= 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		var op *net.OpError
		if err == nil || delay > time.Second || !errors.As(err, &op) || op.Op != "dial" || !errors.Is(op.Err, syscall.ECONNREFUSED) {
			return resp, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

func probeAliases(client *http.Client, base, token string) error {
	for i, suffix := range aliasSuffixes {
		expected, e := os.ReadFile(filepath.Join(publicDir(), token+suffix))
		if e != nil {
			return e
		}
		target := base + "/sub/" + token + suffix
		var resp *http.Response
		if i == 0 {
			budget := publicationProbeTimeout
			if client.Timeout > 0 && client.Timeout < budget {
				budget = client.Timeout
			}
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			defer cancel()
			resp, e = firstAlias(ctx, client, target)
		} else {
			resp, e = client.Get(target)
		}
		if e != nil {
			return errors.New("HTTPS subscription verification failed")
		}
		b, e := io.ReadAll(io.LimitReader(resp.Body, int64(len(expected))+1))
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 || !bytes.Equal(b, expected) || resp.Header.Get("Cache-Control") != "no-store" {
			return errors.New("served subscription snapshot disagrees")
		}
	}
	return nil
}
