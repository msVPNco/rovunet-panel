package handlers

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/geocountry"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
)

const geoService = `[Unit]
Description=Refresh Rovunet server country from DB-IP Lite
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=%s geo-country --refresh
TimeoutStartSec=180
`
const geoTimer = `[Unit]
Description=Refresh estimated server country daily

[Timer]
OnActiveSec=2min
OnCalendar=daily
RandomizedDelaySec=15s
Persistent=true

[Install]
WantedBy=timers.target
`

// EnsureGeoTimer enables periodic refresh and attempts an initial country
// lookup before returning when no valid country is available. A failed lookup
// leaves the timer enabled and can be reported separately from setup failures.
func EnsureGeoTimer(cfg *config.Config) error {
	self, err := config.SelfPath()
	if err != nil {
		return err
	}
	return configureGeoTimer("/etc/systemd/system", self, cfg, func(args ...string) error {
		output, err := exec.Command("systemctl", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
		}
		return nil
	})
}

func configureGeoTimer(unitDir, self string, cfg *config.Config, systemctl func(...string) error) error {
	if strings.ContainsAny(self, "\n\r\"%\\ \t") {
		return fmt.Errorf("unsupported panel executable path for geographic timer")
	}
	for name, body := range map[string]string{"rovunet-geo-country.service": fmt.Sprintf(geoService, self), "rovunet-geo-country.timer": geoTimer} {
		if err := safefile.Write(filepath.Join(unitDir, name), []byte(body), 0644); err != nil {
			return err
		}
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if err := systemctl("enable", "--now", "rovunet-geo-country.timer"); err != nil {
		return err
	}
	if geocountry.Current(cfg.Path(), cfg.ServerID, time.Now()) == "" {
		return systemctl("start", "rovunet-geo-country.service")
	}
	return nil
}
