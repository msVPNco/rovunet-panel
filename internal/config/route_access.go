package config

import (
	"github.com/msVPNco/rovunet-panel/internal/protocols"
	"time"
)

// AllowsRoute is the shared projection of both pre-migration users and users
// bound to SQLite. Never infer a finite limit simply from a ledger binding.
func (u UserConfig) AllowsRoute(protocol string, path protocols.Path, now time.Time) bool {
	if u.QuotaGB < 0 || (u.Donation || u.FederationGrant != "" || u.SharedLegacyOperation != "") && u.QuotaGB == 0 {
		return false
	}
	if u.ExpiresAt != "" {
		end, err := time.Parse(time.RFC3339, u.ExpiresAt)
		if err != nil || !now.Before(end) {
			return false
		}
	}
	return protocols.Allows(protocol, path, u.QuotaGB > 0, u.ExpiresAt != "", u.SQLiteMeter != nil)
}

func RouteUsers(users []UserConfig, protocol string) []UserConfig {
	now := time.Now()
	var result []UserConfig
	for _, u := range users {
		if u.AllowsRoute(protocol, protocols.Ordinary, now) {
			result = append(result, u)
		}
	}
	return result
}
