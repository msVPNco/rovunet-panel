package cmd

import (
	"fmt"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/coreinstall"
	"github.com/msVPNco/rovunet-panel/internal/handlers"
	"github.com/spf13/cobra"
)

func init() {
	var archive string
	var download, complete bool
	c := &cobra.Command{
		Use: "core-trusttunnel-runtime",
		Short: "Admit pinned TrustTunnel runtime; optionally complete both managed modes",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if download == (archive != "") {
				return fmt.Errorf("select exactly one of --archive or --download")
			}
			var err error
			if download {
				err = coreinstall.DownloadTrustRuntime()
			} else {
				err = coreinstall.InstallTrustRuntime(archive)
			}
			if err != nil || !complete {
				return err
			}
			if err := coreinstall.EnableAutomaticTrustSetup(); err != nil {
				return err
			}
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			return handlers.EnsureAdmittedTrustSetup(cfg, &actions.StdOutput{})
		},
	}
	c.Flags().StringVar(&archive, "archive", "", "Local official Mihomo v1.19.35 gzip release asset")
	c.Flags().BoolVar(&download, "download", false, "Explicitly download and verify the pinned official runtime")
	c.Flags().BoolVar(&complete, "complete", false, "Opt in to automatic provision of both modes; requires valid TLS and host egress isolation")
	rootCmd.AddCommand(c)
}
