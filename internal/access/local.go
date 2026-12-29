// Package access evaluates account restrictions independently of transport,
// credential format and delivery channel. A meter is not itself a limit.
package access

import (
	"context"
	"github.com/msVPNco/rovunet-panel/internal/protocols"
	"regexp"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/quota"
)

var id = regexp.MustCompile("^[0-9a-f]{32}$")

// UnrestrictedLocal is the common admission rule for a local transport that
// cannot reserve bytes or enforce a deadline. Reasons never contain secrets.
// Callers doing I/O must also verify the config snapshot before committing.
func UnrestrictedLocal(cfg *config.Config, accountID, periodID string) (*config.UserConfig, string) {
	if cfg.RecoverySealed {
		return nil, "recovery sealed"
	}
	if !id.MatchString(accountID) || !id.MatchString(periodID) {
		return nil, "missing or invalid account or period ID"
	}
	var u *config.UserConfig
	for i := range cfg.Users {
		if cfg.Users[i].AccountID != accountID {
			continue
		}
		if u != nil {
			return nil, "ambiguous account"
		}
		u = &cfg.Users[i]
	}
	if u == nil || u.PeriodID != periodID || config.ValidateUsername(u.Username) != nil {
		return nil, "account or period changed"
	}
	for i := range cfg.Users {
		if &cfg.Users[i] != u && cfg.Users[i].Username == u.Username {
			return nil, "ambiguous username"
		}
	}
	if u.Donation {
		return nil, "Free donation"
	}
	if u.FederationGrant != "" || u.SharedLegacyOperation != "" {
		return nil, "shared or federated account"
	}
	if !u.AllowsRoute("openvpn-tcp", protocols.PrivateLeaf, time.Now()) {
		if u.QuotaGB != 0 {
			return nil, "traffic quota requires an enforcing transport"
		}
		return nil, "time limit requires deadline enforcement"
	}
	if cfg.HasCarryHold(u.Username) || config.FiniteUpgradePending(cfg.Path(), u.Username) || config.LegacyPartitionOnHold(cfg.Path(), u.Username) {
		return nil, "account on hold or migrating"
	}
	for _, a := range cfg.Archived {
		if a.AccountID == accountID && a.PeriodID == periodID {
			return nil, "archived period"
		}
	}
	if b := u.SQLiteMeter; b != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if quota.CheckUnlimited(ctx, b.Directory, cfg.ServerID, b.Store, quota.Key{Account: accountID, Period: periodID}) != nil {
			return nil, "cannot confirm an active unlimited SQLite period"
		}
	}
	return u, ""
}
