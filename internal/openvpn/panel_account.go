package openvpn

import (
	"errors"
	"regexp"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/access"
	"github.com/msVPNco/rovunet-panel/internal/config"
)

var panelPrincipal = regexp.MustCompile(`^[0-9a-f]{64}$`)

var errPanelClientDenied = errors.New("OpenVPN requires a current local account without a quota, expiry, donation or hold")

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
	if eligibleAccount(cfg, name) == nil || cfg.VerifyCurrentSnapshot() != nil {
		return errPanelClientDenied
	}
	return nil
}

func eligibleAccount(cfg *config.Config, name string) *config.UserConfig {
	if !panelPrincipal.MatchString(name) {
		return nil
	}
	account, _ := access.UnrestrictedLocal(cfg, name[:32], name[32:])
	return account
}
