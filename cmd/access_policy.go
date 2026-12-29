package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/msVPNco/rovunet-panel/internal/protocols"
	"github.com/spf13/cobra"
)

func init() {
	var jsonOutput bool
	command := &cobra.Command{Use: "access-policy", Short: "Show maximum eligibility by route (use users --action routes for the installed account)", Args: cobra.NoArgs,
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		RunE: func(cmd *cobra.Command, args []string) error {
			rows := protocols.Inventory()
			w := cmd.OutOrStdout()
			if jsonOutput {
				return json.NewEncoder(w).Encode(rows)
			}
			fmt.Fprintln(w, "Standard installation ceilings. Requires live services, quota bridges and explicit OpenVPN enrollment.")
			fmt.Fprintf(w, "%-32s %10s %10s %10s %10s\n", "Route", "Unlimited", "Timed", "Quota", "Both")
			var totals [4]int
			for _, r := range rows {
				fmt.Fprintf(w, "%-32s", r.ID)
				for i, b := range []bool{r.Unlimited, r.Timed, r.Quota, r.Both} {
					val := "-"
					if b {
						totals[i]++
						val = "yes"
					}
					fmt.Fprintf(w, " %10s", val)
				}
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "%-32s %10d %10d %10d %10d\n", "Maximum", totals[0], totals[1], totals[2], totals[3])
			return nil
		}}
	command.Flags().BoolVar(&jsonOutput, "json", false, "Print machine-readable capabilities")
	rootCmd.AddCommand(command)
}
