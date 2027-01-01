package handlers

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/geocountry"
)

func TestGeoTimerStartsUnknownCountryDuringSetup(t *testing.T) {
	lookupErr := errors.New("country database unavailable")
	for _, tc := range []struct {
		name  string
		state geocountry.State
		fail  bool
	}{
		{name: "fresh"},
		{name: "lookup failure leaves retry timer enabled", fail: true},
		{name: "manual location retained", state: geocountry.State{Country: "DE", Source: "manual"}},
		{name: "stale location refreshed", state: geocountry.State{Country: "DE", Source: "db-ip", Checked: time.Now().Add(-8 * 24 * time.Hour)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.json")
			cfg := config.Default()
			if err := cfg.SaveTo(path); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.LoadFrom(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.state.Source != "" {
				state := tc.state
				state.Version, state.ServerID = 1, cfg.ServerID
				if err := geocountry.Save(path, state); err != nil {
					t.Fatal(err)
				}
			}
			var calls []string
			err = configureGeoTimer(dir, "/usr/local/bin/rovunet", cfg, func(args ...string) error {
				calls = append(calls, strings.Join(args, " "))
				if args[0] == "start" {
					if tc.fail {
						return lookupErr
					}
					return geocountry.Save(path, geocountry.State{
						Version: 1, ServerID: cfg.ServerID, Country: "DE", Source: "db-ip", Checked: time.Now(),
					})
				}
				return nil
			})
			want := []string{"daemon-reload", "enable --now rovunet-geo-country.timer"}
			if tc.state.Source != "manual" {
				want = append(want, "start rovunet-geo-country.service")
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("systemctl calls = %v, want %v", calls, want)
			}
			unit, readErr := os.ReadFile(filepath.Join(dir, "rovunet-geo-country.service"))
			if readErr != nil || !strings.Contains(string(unit), "ExecStart=/usr/local/bin/rovunet geo-country --refresh") {
				t.Fatalf("unexpected refresh service: %q, %v", unit, readErr)
			}
			if tc.fail {
				if !errors.Is(err, lookupErr) || geocountry.Current(path, cfg.ServerID, time.Now()) != "" {
					t.Fatalf("failed refresh fabricated a country or lost the error: %v", err)
				}
			} else if got := geocountry.Current(path, cfg.ServerID, time.Now()); err != nil || got != "DE" {
				t.Fatalf("country was not available on return: %q, %v", got, err)
			}
		})
	}
}
