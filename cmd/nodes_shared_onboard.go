package cmd

import (
 "context"
 "crypto/ed25519"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "time"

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
// waitLocalReadiness never repairs, starts or enrolls anything. A pending
// public certificate may become valid while the existing services run.
func waitLocalReadiness(ctx context.Context,wait,interval time.Duration,check func(context.Context)error)error{
 if check==nil||wait<0||wait>120*time.Second||interval<=0{return errors.New("invalid readiness wait")}
 if wait==0{return check(ctx)}
 c,cancel:=context.WithTimeout(ctx,wait);defer cancel()
 for {
  if c.Err()!=nil{return errors.New("strict node readiness unavailable before deadline")}
  if e:=check(c);e==nil&&c.Err()==nil{return nil}
  timer:=time.NewTimer(interval)
  select{
  case <-c.Done():timer.Stop();return errors.New("strict node readiness unavailable before deadline")
  case <-timer.C:
  }
 }
}
func newReadyLocalCommand()*cobra.Command{
 var seconds int
 command:=&cobra.Command{Use:"ready-local",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if seconds<0||seconds>120{return errors.New("readiness wait must be between zero and 120 seconds")}
  cfg,e:=config.Load();if e!=nil{return errors.New("candidate configuration unavailable")}
  if e=cfg.RefreshIfChanged();e!=nil||!dedicatedNode(cfg){return errors.New("candidate is not a dedicated federation node")}
  server:=cfg.ServerID
  if e=waitLocalReadiness(c.Context(),time.Duration(seconds)*time.Second,4*time.Second,func(ctx context.Context)error{
   if e:=cfg.RefreshIfChanged();e!=nil||cfg.ServerID!=server||!dedicatedNode(cfg){return errors.New("candidate identity or dedicated state changed")}
   return (handlers.FederatedNode{Cfg:cfg}).CheckReadiness(ctx,server)
  });e!=nil{return errors.New("strict node readiness unavailable")}
  fmt.Fprintln(c.OutOrStdout(),"ready");return nil
 }}
 command.Flags().IntVar(&seconds,"wait-seconds",0,"Wait for existing native services and trusted TLS (maximum 120s; no mutation)")
 return command
}

func newOnboardReadyCommand(dir *string)*cobra.Command{return newOnboardCommand(dir,false)}
func newOnboardNativeCommand(dir *string)*cobra.Command{return newOnboardCommand(dir,true)}

func newOnboardCommand(dir *string,native bool)*cobra.Command{
 var ip,digest,fingerprint,domain,email,candidateFile string
 use,short:="onboard-ready","Enroll an already prepared dedicated candidate (preview; no service installation)"
 if native{use,short="onboard-native","Configure and enroll a fresh dedicated VPS using an independently trusted candidate (preview)"}
 command:=&cobra.Command{Use:use,Short:short,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if e:=requireNoManagerStandby(*dir);e!=nil{return e}
  tty,e:=os.OpenFile("/dev/tty",os.O_RDWR,0);if e!=nil{return errors.New("onboarding requires an interactive terminal")}
  isTTY:=term.IsTerminal(int(tty.Fd()));tty.Close();if !isTTY{return errors.New("onboarding requires an interactive terminal")}
  _,key,e:=loadManager(*dir);if e!=nil{return errors.New("initialize the coordinator before onboarding")}
  var identity nodeSSHIdentity
  confirm:=func(actual string)(bool,error){return actual==fingerprint,nil}
  password:=func()(string,error){return prompt.Password("VPS root password (not saved)")}
  prove:=func(candidate vpsbootstrap.CompatibleNode,agent func([]byte)([]byte,error))error{
   n:=sharedquota.Node{ID:candidate.ID,PublicKey:candidate.PublicKey}
   return verifyNodeReadiness(c.Context(),n,key,func(_ context.Context,_ sharedquota.Node,raw []byte)([]byte,error){return agent(raw)})
  }
  management:=func(host ssh.PublicKey)(ssh.PublicKey,error){
   var e error
   identity,e=persistNodeSSHIdentity(c.Context(),*dir,ip,host);if e!=nil{return nil,e}
   return identity.PublicKey,nil
  }
  var result vpsbootstrap.CompatibleNode
  if native{
   request:=vpsbootstrap.NativeBootstrapRequest{IP:ip,Domain:domain,ACMEEmail:email}
   if candidateFile!=""{
    result,e=vpsbootstrap.PrepareNativeCompatibleNodeWithCandidate(c.Context(),request,digest,candidateFile,key.Public().(ed25519.PublicKey),confirm,password,prove,management)
   }else{
    result,e=vpsbootstrap.PrepareNativeCompatibleNode(c.Context(),request,digest,key.Public().(ed25519.PublicKey),confirm,password,prove,management)
   }
  }else{
   result,e=vpsbootstrap.PrepareCompatibleNode(c.Context(),ip,digest,key.Public().(ed25519.PublicKey),confirm,password,prove,management)
  }
  if e!=nil{return e}
  n:=sharedquota.Node{ID:result.ID,Host:identity.Host,Port:22,SSHKey:identity.KeyPath,KnownHosts:identity.KnownHostsPath,PublicKey:result.PublicKey}
  // Key-only transport is separate: proof using the initial password session
  // is never sufficient to activate a node or allocate new quota.
  if e=enrollVerifiedNode(c.Context(),*dir,n,sshNode);e!=nil{return errors.New("key-only signed enrollment not confirmed; no new membership committed")}
  fmt.Fprintln(c.OutOrStdout(),"dedicated candidate node verified and enrolled:",n.ID)
  return nil
 }}
 command.Flags().StringVar(&ip,"ip","","IP of the dedicated candidate VPS")
 command.Flags().StringVar(&digest,"sha256","","Independently trusted installed candidate binary SHA-256")
 command.Flags().StringVar(&fingerprint,"fingerprint","","Exact SSH SHA256 fingerprint from provider console")
 for _,name:=range []string{"ip","sha256","fingerprint"}{_ = command.MarkFlagRequired(name)}
 if native{
  command.Flags().StringVar(&candidateFile,"candidate-file","","Local exact trusted preview ELF to upload without replacing an installation; omission requires it already installed")
  command.Flags().StringVar(&domain,"domain","","Explicit owner-controlled DNS hostname already pointing to the VPS")
  command.Flags().StringVar(&email,"acme-email","","Explicit owner-authorized ACME contact email")
  for _,name:=range []string{"domain","acme-email"}{_ = command.MarkFlagRequired(name)}
 }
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

// No mutation of DNS or existing installs: this separate command prepares
// the exact dedicated configuration, not the general-purpose install wizard.
func newPrepareNativeConfigCommand()*cobra.Command{
 var domain,ip,email string
 c:=&cobra.Command{Use:"prepare-native-config",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  // Existing-config retry is read-only, before even making the node lock.
  if _,e:=os.Lstat(config.DefaultConfigDir);e==nil{
   if e=handlers.VerifyNativeFederationConfig(c.Context(),domain,ip,email);e!=nil{return e}
   fmt.Fprintln(c.OutOrStdout(),"dedicated native configuration verified; no changes made")
   return nil
  }else if !os.IsNotExist(e){return e}
  if e:=checkFreshNativeState();e!=nil{return e}
  unlock,e:=lockDirectoryContext(c.Context(),nodeRoot);if e!=nil{return e};defer unlock()
  if _,e=os.Lstat(config.DefaultConfigDir);os.IsNotExist(e){
   if e=checkFreshNativeState();e!=nil{return e}
  }else if e!=nil{return e}else{
   // A concurrent config creator must never be treated as fresh.
   return handlers.VerifyNativeFederationConfig(c.Context(),domain,ip,email)
  }
  if e=handlers.PrepareNativeFederationConfig(c.Context(),domain,ip,email);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"dedicated native configuration prepared; quota binding, engine, services and verified TLS still required")
  return nil
 }}
 c.Flags().StringVar(&domain,"domain","","Owner-controlled DNS-only hostname pointing to this VPS")
 c.Flags().StringVar(&ip,"ip","","Public VPS IP matching all hostname DNS answers")
 c.Flags().StringVar(&email,"acme-email","","Owner-authorized ACME contact email")
 for _,name:=range []string{"domain","ip","acme-email"}{_ = c.MarkFlagRequired(name)}
 return c
}

func checkFreshNativeState()error{
 for _,row:=range []struct{dir,allowed string}{{nodeRoot,"write.lock"},{filepath.Dir(nodeRoot),filepath.Base(nodeRoot)}}{
  if st,e:=os.Lstat(row.dir);e==nil{
   if !st.IsDir()||st.Mode()&os.ModeSymlink!=0{return errors.New("unsafe previous quota state")}
   entries,e:=os.ReadDir(row.dir);if e!=nil{return e}
   for _,entry:=range entries{if entry.Name()!=row.allowed{return errors.New("previous quota or federation state exists; recover rather than create a new node")}}
  }else if !os.IsNotExist(e){return e}
 }
 for _,path:=range []string{"/etc/slipgate","/var/lib/rovunet","/var/lib/slipgate","/var/lib/slipgate-quota"}{
  if _,e:=os.Lstat(path);!os.IsNotExist(e){return errors.New("previous panel state exists")}
 }
 for _,pattern:=range []string{"/etc/systemd/system/rovunet-*.service","/etc/systemd/system/rovunet-*.timer","/etc/systemd/system/slipgate-*.service"}{
  matches,e:=filepath.Glob(pattern);if e!=nil||len(matches)!=0{return errors.New("existing panel service state must not be overwritten")}
 }
 return nil
}

func newPrepareNativeEngineCommand()*cobra.Command{
 return &cobra.Command{Use:"prepare-native-engine",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  // Reject an unconfigured server without creating even the node lock.
  if _,e:=os.Lstat(config.DefaultConfigFile);e!=nil{return errors.New("dedicated native configuration required")}
  if _,e:=os.Lstat(filepath.Join(nodeRoot,"empty-pool.server"));e!=nil{return errors.New("dedicated pool receipt required")}
  unlock,e:=lockDirectoryContext(c.Context(),nodeRoot);if e!=nil{return e};defer unlock()
  cfg,e:=config.Load();if e!=nil{return e}
  saved,e:=privateRead(filepath.Join(nodeRoot,"empty-pool.server"),64)
  if e!=nil||string(saved)!=cfg.ServerID{return errors.New("dedicated pool identity receipt mismatch")}
  if e=handlers.PrepareNativeFederationEngine(c.Context());e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"reviewed naive runtime prepared; services and TLS not started")
  return nil
 }}
}

func newStartNativeServicesCommand()*cobra.Command{
 return &cobra.Command{Use:"start-native-services",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if _,e:=os.Lstat(filepath.Join(nodeRoot,"empty-pool.server"));e!=nil{return errors.New("dedicated pool receipt required")}
  unlock,e:=lockDirectoryContext(c.Context(),nodeRoot);if e!=nil{return e};defer unlock()
  cfg,e:=config.Load();if e!=nil{return e}
  saved,e:=privateRead(filepath.Join(nodeRoot,"empty-pool.server"),64)
  if e!=nil||string(saved)!=cfg.ServerID{return errors.New("dedicated pool identity receipt mismatch")}
  if e=handlers.StartNativeFederationServices(c.Context());e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"dedicated native services active; public TLS readiness still required before enrollment")
  return nil
 }}
}
