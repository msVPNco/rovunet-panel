package openvpn

import (
	"errors"
	"regexp"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

var panelPrincipal = regexp.MustCompile(`^[0-9a-f]{64}$`)

var errPanelClientDenied = errors.New("OpenVPN preview account is not eligible")

// IssuePanelClient binds the certificate to the persisted account and period.
// The preview accepts only accounts that require neither metering nor expiry enforcement.
func (a *Authority) IssuePanelClient(configPath, accountID, periodID string, starts, expires time.Time) (Identity, error) {
	if len(accountID) != 32 || len(periodID) != 32 {
		return Identity{}, errPanelClientDenied
	}
	name := accountID + periodID
	if err := VerifyPanelClient(configPath, name); err != nil {
		return Identity{}, err
	}
	return a.IssueClient(name, starts, expires)
}

// VerifyPanelClient runs after the OpenVPN engine verifies the TLS certificate.
// It controls new connections and renegotiations, not already admitted traffic.
func VerifyPanelClient(configPath, name string) error {
	if !panelPrincipal.MatchString(name) {
		return errPanelClientDenied
	}
	cfg, err := config.LoadFrom(configPath)
	if err != nil || cfg.RecoverySealed {
		return errPanelClientDenied
	}
	accountID, periodID := name[:32], name[32:]
	var account *config.UserConfig
	for i := range cfg.Users {
		candidate := &cfg.Users[i]
		if candidate.AccountID != accountID {
			continue
		}
		if account != nil {
			return errPanelClientDenied
		}
		account = candidate
	}
	if account == nil || account.PeriodID != periodID || config.ValidateUsername(account.Username) != nil ||
		account.QuotaGB != 0 || account.ExpiresAt != "" || account.Donation || account.SQLiteMeter != nil ||
		account.FederationGrant != "" || account.SharedLegacyOperation != "" || cfg.HasCarryHold(account.Username) ||
		config.FiniteUpgradePending(cfg.Path(), account.Username) || config.LegacyPartitionOnHold(cfg.Path(), account.Username) {
		return errPanelClientDenied
	}
	for _, archived := range cfg.Archived {
		if archived.AccountID == accountID && archived.PeriodID == periodID {
			return errPanelClientDenied
		}
	}
	if err := cfg.VerifyCurrentSnapshot(); err != nil {
		return errPanelClientDenied
	}
	return nil
}
