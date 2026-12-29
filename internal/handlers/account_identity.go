package handlers

import (
	"errors"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/usage"
)

// Never guess that two historical records are the same account. Missing
// stable identifiers are filled by mintIDs only after checking existing ones.
func validateAccountingIdentities(c *config.Config) error {
	if err := c.ValidateSubscriptionTokens(); err != nil {
		return err
	}
	usernames, accounts, periods, tokens := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, u := range c.Users {
		if config.ValidateUsername(u.Username) != nil || usernames[u.Username] || accounts[u.AccountID] || periods[u.PeriodID] || tokens[u.SubToken] || u.QuotaGB < 0 || u.UsageBase < 0 {
			return errors.New("ambiguous or invalid active account, resolve before migrating")
		}
		if u.ExpiresAt != "" {
			if _, err := time.Parse(time.RFC3339, u.ExpiresAt); err != nil {
				return errors.New("invalid account expiry")
			}
		}
		usernames[u.Username] = true
		for _, entry := range []struct {
			key  string
			seen map[string]bool
		}{{u.AccountID, accounts}, {u.PeriodID, periods}, {u.SubToken, tokens}} {
			if entry.key == "" {
				continue
			}
			if !validPublicationID(entry.key) {
				return errors.New("invalid account identifier")
			}
			entry.seen[entry.key] = true
		}
	}
	for _, a := range c.Archived {
		if periods[a.PeriodID] || tokens[a.SubToken] {
			return errors.New("active and archived account overlap")
		}
	}
	return nil
}

func awaitingMeter(c *config.Config, u config.UserConfig) bool {
	return c.Path() != "" && !c.RecoverySealed && u.SQLiteMeter == nil && u.QuotaGB == 0 && !u.Donation && u.FederationGrant == "" && u.SharedLegacyOperation == "" && validPublicationID(c.ServerID, u.AccountID, u.PeriodID, u.SubToken)
}
func hasPendingMeter(c *config.Config) bool {
	for _, u := range c.Users {
		if awaitingMeter(c, u) {
			return true
		}
	}
	return false
}

// Retry only after a real counter sample has appeared, never by creating a
// fictitious zero balance. Finite accounts require the quiesced upgrade lane.
func retryRecordedMeters(c *config.Config) error {
	for _, u := range c.Users {
		if !awaitingMeter(c, u) {
			continue
		}
		_, e := usage.RecordedSnapshot(u.Username)
		if errors.Is(e, usage.ErrNoAccountEvidence) {
			continue
		}
		if e != nil {
			return e
		}
		return installAccounting(c, nil)
	}
	return nil
}
