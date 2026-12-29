package warp

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type auditRoundTrip func(*http.Request) (*http.Response, error)

func (f auditRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type auditTruncated struct{}

func (auditTruncated) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (auditTruncated) Close() error             { return nil }

func TestAuditRegistrationResponse(t *testing.T) {
	old := httpClient
	defer func() { httpClient = old }()
	for _, tc := range []struct {
		status int
		body   io.ReadCloser
		want   string
	}{
		{503, io.NopCloser(strings.NewReader("private body")), "WARP API returned HTTP 503"},
		{200, io.NopCloser(strings.NewReader(strings.Repeat("a", 65537))), "WARP response exceeds 65536 bytes"},
		{200, auditTruncated{}, "read WARP response: unexpected EOF"},
	} {
		httpClient = &http.Client{Transport: auditRoundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.status, Body: tc.body}, nil
		})}
		_, err := registerWARP()
		if err == nil || err.Error() != tc.want {
			t.Fatalf("got %v, want %s", err, tc.want)
		}
	}
}
