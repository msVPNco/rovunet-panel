package handlers

import (
	"context"
	"fmt"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/quota"
)

// DonationUsage is the credential-free accounting view for the Free publisher.
// Missing accounts or uncertain readings never authorize catalog retirement.
type DonationUsage struct {
	DonationID string `json:"donation_id"`
	CreatedAt  string `json:"created_at"`
	UsedBytes  int64  `json:"used_bytes"`
	Status     string `json:"status"`
}

type DonationUsageReport struct {
	Version   int             `json:"version"`
	SampledAt string          `json:"sampled_at"`
	Donations []DonationUsage `json:"donations"`
}

func ReadDonationUsage(ctx context.Context, cfg *config.Config, now time.Time) (DonationUsageReport, error) {
	out := DonationUsageReport{Version: 1, SampledAt: now.UTC().Format(time.RFC3339), Donations: []DonationUsage{}}
	if cfg.RecoverySealed {
		return out, fmt.Errorf("donation accounting is sealed")
	}
	err := cfg.WithCurrentFile(func() error {
		const allowance = int64(donationQuotaGB) << 30
		eligible := func(u config.UserConfig) (string, bool) {
			if u.ExpiresAt != "" || cfg.HasCarryHold(u.Username) {
				return "", false
			}
			created, _, err := donationWindow(u, now)
			return created, err == nil
		}
		for _, user := range cfg.Users {
			if err := ctx.Err(); err != nil {
				return err
			}
			created, ok := eligible(user)
			if !ok || user.SQLiteMeter == nil {
				continue
			}
			binding := user.SQLiteMeter
			store, err := quota.Open(ctx, binding.Directory, cfg.ServerID, binding.Store)
			if err != nil {
				continue
			}
			report, err := store.Metadata(ctx, quota.Key{Account: user.AccountID, Period: user.PeriodID})
			store.Close()
			if err != nil || report.State != "active" || report.LimitKind != "finite" ||
				report.Limit != allowance || report.Confirmed < 0 || report.Confirmed > allowance {
				continue
			}
			status := "active"
			if report.Confirmed == allowance {
				status = "exhausted"
			}
			out.Donations = append(out.Donations, DonationUsage{DonationID: user.AccountID,
				CreatedAt: created, UsedBytes: report.Confirmed, Status: status})
		}
		for _, archived := range cfg.Archived {
			created, ok := eligible(archived.UserConfig)
			if !ok || archived.SQLiteMeter == nil || archived.Reason != "traffic limit" {
				continue
			}
			out.Donations = append(out.Donations, DonationUsage{DonationID: archived.AccountID,
				CreatedAt: created, UsedBytes: allowance, Status: "exhausted"})
		}
		return nil
	})
	return out, err
}
