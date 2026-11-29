package cmd

import (
	"fmt"

	"github.com/msVPNco/rovunet-panel/internal/clientcfg"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/setup"
	"github.com/spf13/cobra"
)

// registerReportCommands adds the two read-only commands that turn a server's
// configuration into the DNS table an operator has to create.
func registerReportCommands() {
	var jsonOut bool
	dnsPlan := &cobra.Command{
		Use:   "dns-plan",
		Short: "Print the DNS records this server needs, ready for Cloudflare",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			serverIP := publicAddress(cfg)
			records := setup.RecordsFromConfig(cfg, serverIP)
			if len(records) == 0 {
				fmt.Println("The current configuration needs no DNS records.")
				return nil
			}
			if jsonOut {
				data, err := setup.DNSPlanJSON(records, serverIP)
				if err != nil {
					return err
				}
				fmt.Println(string(data))
				return nil
			}
			fmt.Print(setup.RenderDNSPlan(records))
			return nil
		},
	}
	dnsPlan.Flags().BoolVar(&jsonOut, "json", false, "Print machine-readable JSON")
	rootCmd.AddCommand(dnsPlan)

	report := &cobra.Command{
		Use:   "setup-report",
		Short: "Show the saved setup report and refresh it from the current configuration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			serverIP := publicAddress(cfg)
			records := setup.RecordsFromConfig(cfg, serverIP)
			fmt.Print(setup.RenderDNSPlan(records))
			if len(records) == 0 {
				return nil
			}
			reportPath, jsonPath, err := setup.WriteReports(records, serverIP, config.DefaultConfigDir)
			if err != nil {
				// The report is a convenience; showing it already succeeded.
				fmt.Printf("\nThe saved copy could not be refreshed: %v\n", err)
				return nil
			}
			fmt.Printf("\nSaved: %s\n       %s\n", reportPath, jsonPath)
			return nil
		},
	}
	rootCmd.AddCommand(report)
}

// publicAddress is the value to put in the A records: the detected public
// address, or "" when only a private one is visible. An empty value makes the
// record read "<this server's IP>" instead of a private address clients can
// never reach.
func publicAddress(cfg *config.Config) string {
	ip, public := clientcfg.ServerAddress(cfg)
	if !public {
		return ""
	}
	return ip
}
