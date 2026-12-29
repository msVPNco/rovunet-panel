package handlers

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/clientcfg"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/prompt"
	"github.com/msVPNco/rovunet-panel/internal/setup"
)

// collectPlan asks the three setup questions (profile, domain, account)
// unless the operator asked for the manual wizard. A nil plan means the
// installer should ask every value itself, which is the historical
// behaviour of `--custom` and `--profile manual`.
func collectPlan(ctx *actions.Context, out actions.OutputWriter) (*setup.Plan, error) {
	if ctx.GetArg("custom") == "true" {
		return nil, nil
	}
	return setup.Collect(currentConfig(), out, ctx.Args)
}

// currentConfig loads the panel configuration, falling back to defaults on a
// fresh server. The plan only needs the existing users and the WARP state.
func currentConfig() *config.Config {
	cfg, err := config.Load()
	if err != nil {
		return config.Default()
	}
	return cfg
}

// printPlanRecords shows the DNS table a plan would need, without installing.
// `rovunet install --print-plan` uses it for a dry run.
func printPlanRecords(plan *setup.Plan, out actions.OutputWriter) {
	records := setup.RecordsFromPlan(plan, publicServerIP())
	if len(records) == 0 {
		return
	}
	out.Print("")
	out.Print(setup.RenderDNSPlan(records))
}

// publicServerIP returns this server's public address, or "" when only a
// private one is visible. An empty value means "prove the record exists",
// not "match a private address that no client can reach".
func publicServerIP() string {
	ip, public := clientcfg.ServerAddress(currentConfig())
	if !public {
		return ""
	}
	return ip
}

// preflightDNS resolves the plan's records once and shows one table. It never
// blocks an install on DNS: the operator can continue and create the records
// afterwards, or wait until they propagate with --wait.
func preflightDNS(ctx *actions.Context, plan *setup.Plan, out actions.OutputWriter) error {
	serverIP := publicServerIP()
	records := setup.RecordsFromPlan(plan, serverIP)
	if len(records) == 0 {
		return nil
	}

	wait := 0
	if raw := ctx.GetArg("wait"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			wait = n
		}
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		text, allOK := setup.RenderCheck(setup.CheckRecords(context.Background(), records, 8))
		out.Print("")
		out.Print(text)
		if allOK {
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		out.Info(fmt.Sprintf("Waiting for DNS to propagate; checking again in 10s (%s left)", time.Until(deadline).Round(time.Second)))
		time.Sleep(10 * time.Second)
	}

	if ctx.GetArg("yes") == "true" || ctx.GetArg("print-plan") == "true" {
		return nil
	}
	out.Warning("The install continues; certificate-backed protocols stay pending until these records exist.")
	ok, err := prompt.ConfirmYes("Continue with the install?")
	if err != nil {
		return err
	}
	if !ok {
		return setup.ErrCancelled
	}
	return nil
}
