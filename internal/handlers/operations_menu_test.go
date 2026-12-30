package handlers

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

func TestUserMenuShowsOneDonationAndNoOpenVPNManagement(t *testing.T) {
	count := 0
	for _, option := range userMenuOptions() {
		if strings.HasPrefix(option.Value, "donat") {
			count++
		}
		if strings.HasPrefix(option.Value, "openvpn") {
			t.Fatalf("manual OpenVPN option leaked into Users: %s", option.Value)
		}
	}
	if count != 1 {
		t.Fatalf("expected one donation option, got %d", count)
	}
}

func TestQueuedDonationReusesAccountAfterFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "free-donation")
	accounts := map[string]bool{}
	prepared := []string{}
	prepare := func(name string) error {
		prepared = append(prepared, name)
		accounts[name] = true
		return nil
	}
	err := finishQueuedDonation(dir, prepare, func(string) error {
		return errors.New("synthetic transport outage")
	})
	if err == nil {
		t.Fatal("expected a pending donation")
	}
	if err := finishQueuedDonation(dir, prepare, func(name string) error {
		if !accounts[name] {
			t.Fatal("publisher did not use the prepared account")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(prepared) != 2 || prepared[0] != prepared[1] || len(accounts) != 1 {
		t.Fatalf("retry created another account: %v", prepared)
	}
	if _, err := os.Stat(filepath.Join(dir, "pending")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending file remained after confirmation")
	}
	if err := finishQueuedDonation(dir, prepare, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 2 {
		t.Fatal("a separate confirmed request did not create its own donation")
	}
}

func TestQueuedDonationRefusesUnsafeState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pending")
	if err := os.Symlink(filepath.Join(dir, "missing"), path); err != nil {
		t.Fatal(err)
	}
	unexpected := func(string) error {
		t.Fatal("unsafe state must not reach accounting or publication")
		return nil
	}
	if err := finishQueuedDonation(dir, unexpected, unexpected); err == nil {
		t.Fatal("accepted a symlink")
	}
}

func TestTelegramProbeSeparatesTokenAndWebhookErrors(t *testing.T) {
	const token = "123456:synthetic_fixture"
	for _, test := range []struct {
		name      string
		rejected  bool
		webhook   bool
		wantError string
	}{
		{name: "healthy"},
		{name: "rejected", rejected: true, wantError: "rejected"},
		{name: "webhook", webhook: true, wantError: "webhook"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.rejected {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch r.URL.Path {
				case "/bot" + token + "/getMe":
					io.WriteString(w, `{"ok":true,"result":{"is_bot":true,"username":"ExampleBot"}}`)
				case "/bot" + token + "/getWebhookInfo":
					if test.webhook {
						io.WriteString(w, `{"ok":true,"result":{"url":"https://private.example.invalid/"}}`)
					} else {
						io.WriteString(w, `{"ok":true,"result":{"url":""}}`)
					}
				default:
					t.Errorf("unexpected Telegram request")
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			name, err := probeBot(server.URL, server.Client(), token)
			if test.wantError == "" {
				if err != nil || name != "ExampleBot" {
					t.Fatalf("probe result %q, %v", name, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.wantError) ||
				strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "private.example") {
				t.Fatalf("incorrect or unsafe failure message: %v", err)
			}
		})
	}
}

func TestTelegramBindingUsesPanelHTTPSAndRejectsSharedIdentity(t *testing.T) {
	cfg := &config.Config{Tunnels: []config.TunnelConfig{{Transport: config.TransportNaive, Enabled: true, Domain: "panel.example.invalid"}}}
	var settings telegramSettings
	token := strings.Repeat("a", 32)
	if err := bindTelegram(&settings, cfg, "1234", token); err != nil {
		t.Fatal(err)
	}
	if settings.Host != "panel.example.invalid" || settings.Users["1234"] != "/sub/"+token+".json" {
		t.Fatal("subscription address was not derived from the panel")
	}
	if err := bindTelegram(&settings, cfg, "5678", token); err == nil {
		t.Fatal("one subscription was linked to two Telegram IDs")
	}
	if err := bindTelegram(&settings, cfg, "1234", strings.Repeat("b", 32)); err != nil {
		t.Fatal(err)
	}
	if len(settings.Users) != 1 {
		t.Fatal("unexpected duplicate binding")
	}
}
