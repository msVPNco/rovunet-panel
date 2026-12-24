//go:build linux

package cmd

import (
	"errors"
	"os"
 "os/user"
 "strconv"

	"github.com/msVPNco/rovunet-panel/internal/sharedquota"
	"github.com/spf13/cobra"
)

func newStandbyReceiverCommand() *cobra.Command {
	return &cobra.Command{
		Use:"standby-receive",Hidden:true,Args:cobra.NoArgs,
		// In particular, never run the root command's operational migration
		// while serving this separately scoped SSH identity.
		PersistentPreRunE:func(_ *cobra.Command,_ []string)error{return nil},
		RunE:func(c *cobra.Command,_ []string)error{
			if os.Getenv("SSH_ORIGINAL_COMMAND")!=sharedquota.StandbyReceiveCommand {
				return errors.New("standby receiver requires its fixed SSH command")
			}
			return sharedquota.ReceiveStandbyFromDirectory(sharedquota.StandbyReceiverDirectory,c.InOrStdin(),c.OutOrStdout())
		},
	}
}

func newSuccessorGenesisReceiverCommand() *cobra.Command {
 return &cobra.Command{
  Use:"standby-genesis-receive",Hidden:true,Args:cobra.NoArgs,
  PersistentPreRunE:func(_ *cobra.Command,_ []string)error{return nil},
  RunE:func(c *cobra.Command,_ []string)error{
   if os.Getenv("SSH_ORIGINAL_COMMAND")!=sharedquota.SuccessorGenesisReceiveCommand{
    return errors.New("successor genesis receiver requires its fixed SSH command")
   }
   if os.Geteuid()!=0{
    u,e:=user.LookupId(strconv.Itoa(os.Geteuid()));if e!=nil||u.Username!=genesisReceiverUser{return errors.New("dedicated genesis account required")}
   }
   return sharedquota.ReceiveSuccessorGenesisFromDirectory(sharedquota.SuccessorGenesisReceiverDirectory,c.InOrStdin(),c.OutOrStdout())
  },
 }
}

func init(){
 rootCmd.AddCommand(newStandbyReceiverCommand())
 rootCmd.AddCommand(newSuccessorGenesisReceiverCommand())
}
