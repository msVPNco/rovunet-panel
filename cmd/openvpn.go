package cmd

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/openvpn"
	"github.com/spf13/cobra"
)

//go:embed rovunet-openvpn-internet@.service
var internetTemplate string

func init() {
	s := openvpn.Store{Dir: openvpn.StateDir, Config: config.DefaultConfigFile}
	group := &cobra.Command{
		Use: "openvpn", Short: "Opt-in OpenVPN TCP preview for unrestricted local users",
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error { return nil },
	}
	var ep openvpn.Endpoint
	setup := &cobra.Command{Use: "init", Short: "Create a private CA and endpoint without starting a service", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := s.Init(ep); err != nil {
				return err
			}
			cmd.Println("OpenVPN initialized. Review 10.77.0.0/24 routing and firewall before starting the service. No ports opened.")
			return nil
		},
	}
	setup.Flags().StringVar(&ep.Host, "host", "", "Public DNS-only hostname or IP (required)")
	setup.Flags().Uint16Var(&ep.Port, "port", 1194, "OpenVPN TCP port")
	var wan string
	online := &cobra.Command{
		Use: "serve-internet", Short: "Serve public IPv4 via a dedicated TUN and scoped nftables policy", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			panel, err := os.Executable()
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			err = s.ServeInternet(ctx, openvpn.EnginePath, panel, wan, os.Stderr)
			if err == context.Canceled {
				return nil
			}
			return err
		},
	}
	online.Flags().StringVar(&wan, "interface", "", "Existing internet-facing network interface")
	group.AddCommand(&cobra.Command{Use: "internet-unit", Short: "Print the optional systemd template for administrator review", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		_, err := fmt.Fprint(cmd.OutOrStdout(), internetTemplate)
		return err
	}}, online, setup, &cobra.Command{
		Use: "serve", Short: "Supervise OpenVPN 2.6 on 10.77.0.0/24 (no firewall or NAT changes)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			panel, err := os.Executable()
			if err != nil {
				return err
			}
			return s.Serve(cmd.Context(), openvpn.EnginePath, panel, os.Stderr)
		},
	}, &cobra.Command{
		Use: "status", Short: "Check local credentials, OpenVPN, TUN and the managed service", Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			for _, line := range s.LocalStatus(cmd.Context()) {
				cmd.Println(line)
			}
		},
	}, &cobra.Command{
		Use: "endpoint", Short: "Show the configured endpoint, without keys", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			endpoint, err := s.Endpoint()
			if err != nil {
				return err
			}
			cmd.Println(fmt.Sprintf("Configured OpenVPN TCP host %s, port %d. Check service health separately.", endpoint.Host, endpoint.Port))
			return nil
		},
	})
	rootCmd.AddCommand(group)
}
