package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

func TestUserMenuOmitsRetiredFreeAndManualOpenVPN(t *testing.T) {
	for _, option := range userMenuOptions() {
		if strings.HasPrefix(option.Value, "donat") || strings.HasPrefix(option.Value, "openvpn") {
			t.Fatalf("obsolete option leaked into Users: %s", option.Value)
		}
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
