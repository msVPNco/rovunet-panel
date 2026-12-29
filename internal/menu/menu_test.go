package menu

import (
	"testing"

	"github.com/msVPNco/rovunet-panel/internal/i18n"
	"github.com/msVPNco/rovunet-panel/internal/status"
)

// TestCertSummaryPicksSoonest: the overview must show the certificate that
// expires first, and never hide a pending one behind a healthy one.
func TestCertSummaryPicksSoonest(t *testing.T) {
	previous := i18n.Current()
	i18n.Set(i18n.EN)
	defer i18n.Set(previous)

	if got := certSummary(status.Snapshot{}); got != "none" {
		t.Errorf("empty snapshot = %q, want none", got)
	}

	snap := status.Snapshot{Certs: []status.CertState{
		{Host: "pending.example.com", Missing: true},
		{Host: "fine.example.com", DaysLeft: 40},
		{Host: "soon.example.com", DaysLeft: 5},
	}}
	if got, want := certSummary(snap), "soon.example.com (5 days)"; got != want {
		t.Errorf("certSummary = %q, want %q", got, want)
	}

	expired := status.Snapshot{Certs: []status.CertState{{Host: "old.example.com", DaysLeft: -2}}}
	if got, want := certSummary(expired), "old.example.com (expired)"; got != want {
		t.Errorf("expired summary = %q, want %q", got, want)
	}
}

// TestLanguageName: the toggle always shows the language in its own script.
func TestLanguageName(t *testing.T) {
	previous := i18n.Current()
	defer i18n.Set(previous)

	i18n.Set(i18n.EN)
	if got := languageName(); got != "English" {
		t.Errorf("English label = %q", got)
	}
	i18n.Set(i18n.FA)
	if got := languageName(); got != "فارسی" {
		t.Errorf("Persian label = %q", got)
	}
}

// TestTrimLine accepts what a terminal actually sends.
func TestTrimLine(t *testing.T) {
	for in, want := range map[string]string{
		"2\r\n":  "2",
		" 4 \n":  " 4",
		"quit\n": "quit",
		"0":      "0",
	} {
		if got := trimLine(in); got != want {
			t.Errorf("trimLine(%q) = %q, want %q", in, got, want)
		}
	}
}
