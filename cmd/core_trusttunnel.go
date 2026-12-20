package cmd

import (
 "github.com/msVPNco/rovunet-panel/internal/coreinstall"
 "github.com/spf13/cobra"
)

func init(){
 var archive string
 c:=&cobra.Command{Use:"core-trusttunnel-runtime",Short:"Import reviewed, pinned experimental Mihomo archive",Args:cobra.NoArgs,RunE:func(*cobra.Command,[]string)error{return coreinstall.InstallTrustRuntime(archive)}}
 c.Flags().StringVar(&archive,"archive","","Local official Mihomo v1.19.35 gzip release asset")
 _=c.MarkFlagRequired("archive")
 rootCmd.AddCommand(c)
}
