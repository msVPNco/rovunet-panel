package cmd

import (
	"errors"
	"os"
	"strconv"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/openvpn"
	"github.com/spf13/cobra"
)

func init() {
	var configPath, leases string
	verify := &cobra.Command{
		Use:               "openvpn-verify-client DEPTH SUBJECT",
		Hidden:            true,
		Args:              cobra.ExactArgs(2),
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error { return nil },
		RunE: func(_ *cobra.Command, args []string) error {
			depth, err := strconv.Atoi(args[0])
			if err != nil || depth < 0 {
				return errors.New("invalid OpenVPN verification depth")
			}
			if depth != 0 {
				return nil // The issuing chain is validated by OpenVPN itself.
			}
			if leases != "" {
				return openvpn.Admit(configPath, leases, os.Getenv("X509_0_CN"), os.Getenv("tls_digest_sha256_0"))
			}
			return openvpn.VerifyPanelClient(configPath, os.Getenv("X509_0_CN"))
		},
	}
	verify.Flags().StringVar(&configPath, "config", config.DefaultConfigFile, "Panel configuration path")
	verify.Flags().StringVar(&leases, "leases", "", "Managed OpenVPN session directory")
	rootCmd.AddCommand(verify)
}
