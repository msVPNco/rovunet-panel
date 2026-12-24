//go:build linux

package cmd

import (
 "crypto/ed25519"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "os/user"
 "strconv"

 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
)

const genesisReceiverUser = "rovunet-genesis"
const genesisAuthorizedKeysPath = "/etc/ssh/rovunet-genesis-authorized_keys"

func requireLocalGenesisUser()error{
 if os.Geteuid()==0||os.Getenv("SSH_ORIGINAL_COMMAND")!=""{return errors.New("local dedicated genesis account required")}
 u,e:=user.LookupId(strconv.Itoa(os.Geteuid()));if e!=nil||u.Username!=genesisReceiverUser{return errors.New("dedicated genesis account required")}
 return nil
}
func newGenesisReceiverSetupCommand()*cobra.Command{
 var old,successor,transport,confirm string
 c:=&cobra.Command{Use:"standby-genesis-setup-preview",Hidden:true,Args:cobra.NoArgs,
 PersistentPreRunE:func(_ *cobra.Command,_ []string)error{return nil},
 RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="create-dedicated-genesis-receiver"{return errors.New("explicit genesis setup confirmation required")}
  if e:=requireLocalGenesisUser();e!=nil{return e}
  if len(old)>8192{return errors.New("oversized old receiver pins")}
  raw,e:=base64.StdEncoding.Strict().DecodeString(old);if e!=nil{return errors.New("invalid old receiver pins")}
  var pins sharedquota.StandbyReceiverPins
  if sharedquota.Strict(raw,&pins)!=nil{return errors.New("invalid independent old receiver pins")}
  pub,e:=base64.StdEncoding.Strict().DecodeString(successor);if e!=nil||len(pub)!=ed25519.PublicKeySize{return errors.New("valid successor pin required")}
  sshKey,e:=standbyPublicSSHKey(transport);if e!=nil{return e}
  dir:=sharedquota.SuccessorGenesisReceiverDirectory
  if _,e=os.Lstat(dir);e!=nil{return errors.New("owner must provision private genesis directory first")}
  if e=secureDirectory(dir);e!=nil{return e}
  p,e:=sharedquota.ProvisionGenesisReceiver(dir,pins,ed25519.PublicKey(pub),sshKey);if e!=nil{return e}
  return json.NewEncoder(c.OutOrStdout()).Encode(p)
 }}
 c.Flags().StringVar(&old,"old-pins","","Independent old receiver public pins (Base64 JSON)")
 c.Flags().StringVar(&successor,"successor-key","","Candidate public Ed25519 key (Base64)")
 c.Flags().StringVar(&transport,"transport-key","","Independent public SSH key (Base64 wire format)")
 c.Flags().StringVar(&confirm,"confirm","","Explicit local setup confirmation")
 return c
}
func newGenesisReceiverBindCommand()*cobra.Command{
 var confirm string
 c:=&cobra.Command{Use:"standby-genesis-bind-preview",Hidden:true,Args:cobra.NoArgs,
 PersistentPreRunE:func(_ *cobra.Command,_ []string)error{return nil},
 RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="bind-certified-successor"{return errors.New("explicit certificate binding confirmation required")}
  if e:=requireLocalGenesisUser();e!=nil{return e}
  raw,e:=io.ReadAll(io.LimitReader(c.InOrStdin(),int64(sharedquota.MaxGenesisReceiverBinding)+1))
  if e!=nil||len(raw)>sharedquota.MaxGenesisReceiverBinding{return errors.New("invalid local genesis certificate input")}
  var b sharedquota.GenesisReceiverBinding
  if sharedquota.Strict(raw,&b)!=nil{return errors.New("invalid local genesis certificate input")}
  if e=sharedquota.BindGenesisReceiver(sharedquota.SuccessorGenesisReceiverDirectory,b);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Genesis receiver bound to certified successor; no operational authority created.")
  return nil
 }}
 c.Flags().StringVar(&confirm,"confirm","","Explicit local certificate binding confirmation")
 return c
}
func newGenesisReceiverAuthorizeCommand()*cobra.Command{
 var transport,confirm string
 c:=&cobra.Command{Use:"standby-genesis-authorize-preview",Hidden:true,Args:cobra.NoArgs,
 PersistentPreRunE:func(_ *cobra.Command,_ []string)error{return nil},
 RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="install-dedicated-genesis-ssh-key"||os.Getenv("SSH_ORIGINAL_COMMAND")!=""||os.Geteuid()!=0{return errors.New("explicit local administrator confirmation required")}
  u,e:=user.Lookup(genesisReceiverUser);if e!=nil||u.Uid=="0"{return errors.New("dedicated non-root genesis account required")}
  old,e:=user.Lookup(standbyReceiverUser);if e==nil&&old.Uid==u.Uid{return errors.New("genesis receiver UID must be distinct")}
  key,e:=standbyPublicSSHKey(transport);if e!=nil{return e}
  line,e:=sharedquota.SuccessorGenesisAuthorizedKeyLine(key);if e!=nil{return e}
  if e=installDedicatedReceiverKey(genesisAuthorizedKeysPath,line);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Restricted genesis public key installed; owner must verify dedicated sshd Match policy.")
  return nil
 }}
 c.Flags().StringVar(&transport,"transport-key","","Dedicated SSH public key (Base64 wire format)")
 c.Flags().StringVar(&confirm,"confirm","","Explicit local key installation confirmation")
 return c
}
func init(){rootCmd.AddCommand(newGenesisReceiverSetupCommand(),newGenesisReceiverBindCommand(),newGenesisReceiverAuthorizeCommand())}
