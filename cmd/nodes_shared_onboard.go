package cmd

import (
 "context"
 "crypto/ed25519"
 "errors"
 "fmt"
 "os"
 "path/filepath"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/prompt"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/msVPNco/rovunet-panel/internal/vpsbootstrap"
 "github.com/spf13/cobra"
 "golang.org/x/crypto/ssh"
 "golang.org/x/term"
)

func dedicatedNode(cfg *config.Config)bool{
 if cfg==nil||!federation.ID(cfg.ServerID)||cfg.RecoverySealed{return false}
 for _,u:=range cfg.Users{if !federation.ID(u.FederationGrant){return false}}
 for _,u:=range cfg.Archived{if !federation.ID(u.FederationGrant){return false}}
 return true
}
func newReadyLocalCommand()*cobra.Command{
 return &cobra.Command{Use:"ready-local",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  cfg,e:=config.Load();if e!=nil{return errors.New("candidate configuration unavailable")}
  if e=cfg.RefreshIfChanged();e!=nil||!dedicatedNode(cfg){return errors.New("candidate is not a dedicated federation node")}
  if e=(handlers.FederatedNode{Cfg:cfg}).CheckReadiness(c.Context(),cfg.ServerID);e!=nil{return errors.New("strict node readiness unavailable")}
  fmt.Fprintln(c.OutOrStdout(),"ready");return nil
 }}
}

func newOnboardReadyCommand(dir *string)*cobra.Command{
 var ip,digest,fingerprint string
 command:=&cobra.Command{Use:"onboard-ready",Short:"Enroll an already prepared dedicated candidate (preview; no service installation)",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  tty,e:=os.OpenFile("/dev/tty",os.O_RDWR,0);if e!=nil{return errors.New("onboarding requires an interactive terminal")}
  isTTY:=term.IsTerminal(int(tty.Fd()));tty.Close();if !isTTY{return errors.New("onboarding requires an interactive terminal")}
  _,key,e:=loadManager(*dir);if e!=nil{return errors.New("initialize the coordinator before onboarding")}
  var identity nodeSSHIdentity
  result,e:=vpsbootstrap.PrepareCompatibleNode(c.Context(),ip,digest,key.Public().(ed25519.PublicKey),
   func(actual string)(bool,error){return actual==fingerprint,nil},
   func()(string,error){return prompt.Password("VPS root password (not saved)")},
   func(candidate vpsbootstrap.CompatibleNode,agent func([]byte)([]byte,error))error{
    n:=sharedquota.Node{ID:candidate.ID,PublicKey:candidate.PublicKey}
    return verifyNodeReadiness(c.Context(),n,key,func(_ context.Context,_ sharedquota.Node,raw []byte)([]byte,error){return agent(raw)})
   },
   func(host ssh.PublicKey)(ssh.PublicKey,error){
    var e error
    identity,e=persistNodeSSHIdentity(c.Context(),*dir,ip,host);if e!=nil{return nil,e}
    return identity.PublicKey,nil
   })
  if e!=nil{return e}
  n:=sharedquota.Node{ID:result.ID,Host:identity.Host,Port:22,SSHKey:identity.KeyPath,KnownHosts:identity.KnownHostsPath,PublicKey:result.PublicKey}
  // Key-only transport is separate: proof using the initial password session
  // is never sufficient to activate a node or allocate new quota.
  if e=enrollVerifiedNode(c.Context(),*dir,n,sshNode);e!=nil{return errors.New("key-only signed enrollment not confirmed; no new membership committed")}
  fmt.Fprintln(c.OutOrStdout(),"dedicated candidate node verified and enrolled:",n.ID)
  return nil
 }}
 command.Flags().StringVar(&ip,"ip","","IP of the dedicated prepared VPS")
 command.Flags().StringVar(&digest,"sha256","","Independently trusted installed candidate binary SHA-256")
 command.Flags().StringVar(&fingerprint,"fingerprint","","Exact SSH SHA256 fingerprint from provider console")
 for _,name:=range []string{"ip","sha256","fingerprint"}{_ = command.MarkFlagRequired(name)}
 return command
}

 // Local explicit bootstrap; the existing node-state lock serializes this
 // with node-init and agent operations. A permanent receipt in that state
 // also prevents automatic recreation if the entire quota pool disappears.
func newPrepareEmptyPoolCommand()*cobra.Command{
 return &cobra.Command{Use:"prepare-empty-pool",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  cfg,e:=config.Load();if e!=nil{return errors.New("candidate configuration unavailable")}
  unlock,e:=lockDirectoryContext(c.Context(),nodeRoot);if e!=nil{return e};defer unlock()
  if e=prepareEmptyPoolState(nodeRoot,cfg.ServerID,func(mayCreate bool)error{
   return handlers.BindEmptyFederationNative(c.Context(),cfg,mayCreate)
  });e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"dedicated finite quota pool bound; regenerate native service before enrollment");return nil
 }}
}

// Caller holds the same directory lock as node-init/agent.
func prepareEmptyPoolState(dir,server string,prepare func(bool)error)error{
 if !federation.ID(server){return errors.New("invalid candidate node identity")}
 entries,e:=os.ReadDir(dir);if e!=nil{return e}
 mayCreate:=true
 for _,entry:=range entries{if entry.Name()!="write.lock"{mayCreate=false}}
 receipt:=filepath.Join(dir,"empty-pool.server")
 if _,e=os.Lstat(receipt);e==nil{
  saved,e:=privateRead(receipt,64);if e!=nil||string(saved)!=server{return errors.New("empty pool identity receipt mismatch")}
 }else if !os.IsNotExist(e){return e}
 if e=prepare(mayCreate);e!=nil{return e}
 if _,e=os.Lstat(receipt);os.IsNotExist(e){if e=privateCreate(receipt,[]byte(server));e!=nil{return e}}else if e!=nil{return e}
 return safefile.SyncDir(dir)
}
