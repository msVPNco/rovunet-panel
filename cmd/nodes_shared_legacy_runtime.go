package cmd

import (
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/transport"
 "github.com/spf13/cobra"
)

// Production proof is read-only and uses the installed unit/binary, strict
// SQL native arguments, exact generated Caddy route and system TLS trust.
// No test CA, systemctl restart or execution on remote machines occurs here.
func checkInstalledLegacyRuntime(ctx context.Context,cfg *config.Config,j *legacyCutoverJournal)error{
 if cfg.Path()!=config.DefaultConfigFile||cfg.SharedSubscriptionFront==""||cfg.RecoverySealed{return errors.New("installed shared legacy front required")}
 if e:=trustedCoordinatorExecutable();e!=nil{return e}
 if e:=exactCoordinatorUnit(coordinatorUnitPath,coordinatorUnitBody());e!=nil{return e}
 if e:=verifyCoordinatorRunning(ctx);e!=nil{return e}
 tag:=cfg.SharedSubscriptionFront
 front:=cfg.GetTunnel(tag);if front==nil{return errors.New("shared front missing")}
 p:=filepath.Join(config.TunnelDir(tag),"Caddyfile")
 raw,e:=readSharedFrontFile(p,0600,16<<20);if e!=nil{return e}
 if e=transport.VerifyActiveSharedSubscriptionFront(cfg,tag,raw);e!=nil{return e}
 if e=checkInstalledSharedFront(ctx,tag,front.Domain,p);e!=nil{return e}
 u:=cfg.GetUser(j.Stage.Name)
 if u==nil||u.AccountID!=j.Stage.Account||u.PeriodID!=j.Stage.Period||u.SubToken!=j.Stage.Token{return errors.New("legacy runtime account differs")}
 if e=handlers.CheckLegacyNativeProcesses(ctx,cfg,*u);e!=nil{return e}
 return cfg.VerifyCurrentSnapshot()
}
func proveInstalledLegacyPublication(ctx context.Context,cfg *config.Config,j *legacyCutoverJournal)error{
 front:=cfg.GetTunnel(cfg.SharedSubscriptionFront);if front==nil||front.Domain==""{return errors.New("shared front missing")}
 public,local,closeClients:=sharedFrontProbeClients(front.Domain);defer closeClients()
 c,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
 for _,suffix:=range sharedFrontProbeSuffixes{
  if e:=noLegacyStatic(j.Stage.Token);e!=nil{return e}
  direct,e:=readSharedFrontResponse(c,local,"http://"+coordinatorListen,j.Stage.Token,suffix);if e!=nil{return e}
  routed,e:=readSharedFrontResponse(c,public,"https://"+front.Domain,j.Stage.Token,suffix);if e!=nil{return e}
  status:=strings.Contains(suffix,".status.")
  if e=verifySharedFrontProxyResponse(direct,routed,true,status);e!=nil{return e}
  // Compare to an independent fresh request-local SQLite/ledger snapshot;
  // no stale static body or unrelated token can satisfy the runtime proof.
  l,_,e:=loadManager(managerRoot);if e!=nil{return e}
  platform:="android";if strings.HasPrefix(suffix,".windows"){platform="windows"}
  expected,e:=previewLegacyPublication(c,cfg.Path(),l,j,j.Stage.Account,platform,status,time.Now());if e!=nil{return e}
  proof:=sharedFrontResponse{status:200,body:expected,noStore:true,nosniff:true}
  if e=verifySharedFrontProxyResponse(routed,proof,true,status);e!=nil{return e}
 }
 return noLegacyStatic(j.Stage.Token)
}
func installedLegacyPublicationRuntime()legacyPublicationRuntime{
 return legacyPublicationRuntime{check:checkInstalledLegacyRuntime,prove:proveInstalledLegacyPublication}
}


func proveOriginalLegacyStatic(ctx context.Context,cfg *config.Config,j *legacyCutoverJournal)error{
 p,e:=captureLegacyStatic(cfg,j);if e!=nil{return e}
 front:=cfg.GetTunnel(cfg.SharedSubscriptionFront);if front==nil{return errors.New("shared front missing")}
 public,_,closeClients:=sharedFrontProbeClients(front.Domain);defer closeClients()
 c,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
 for i,suffix:=range sharedFrontProbeSuffixes{
  expected,e:=readLegacyPublicResource(filepath.Join(legacyPublicDir(),j.Stage.Token+suffix));if e!=nil{return e}
  if legacyResourceDigest(expected)!=p.OldSHA[i]{return errors.New("old static resource changed")}
  actual,e:=readSharedFrontResponse(c,public,"https://"+front.Domain,j.Stage.Token,suffix);if e!=nil{return e}
  if e=verifySharedFrontStaticResponse(actual,expected);e!=nil{return e}
 }
 return cfg.VerifyCurrentSnapshot()
}

// Installed-only migration. A stale pre-partition stage can be cancelled
// independently; after the hold is published the only valid route is forward
// with the same account, operation and local split. No signing or deployment.
func runInstalledLegacyMigration(ctx context.Context,dir,id,operation string,localGB int64)error{
 if dir!=managerRoot||os.Geteuid()!=0||!federation.ID(id)||!federation.ID(operation)||localGB<1{return errors.New("installed coordinator, exact account/operation and local GiB required")}
 if e:=requireNoManagerStandby(dir);e!=nil{return e}
 path:=config.DefaultConfigFile
 j,e:=readLegacyCutover(dir);if e!=nil{return e}
 if j!=nil&&(j.Stage.Account!=id||j.Stage.Operation!=operation||j.Stage.LocalGB!=localGB||j.ConfigPath!=path){return errors.New("different legacy operation pending; retained")}
 if j==nil&&config.LegacyPartitionPending(path){return errors.New("orphaned legacy hold; retained")}
 if j==nil||(j.Publication==nil&&!config.LegacyPartitionPending(path)){
  // If a former run already committed and removed the journal, do not
  // accidentally stage the same account again.
  l,_,e:=loadManager(dir);if e!=nil{return e}
  if a:=l.Account(id);a!=nil&&a.Legacy!=nil&&a.Legacy.Ready{
   cfg,e:=config.LoadFrom(path);if e!=nil{return e}
   h,e:=config.LegacyAuthorityDigest(cfg,id,operation)
   if e!=nil||a.Legacy.Operation!=operation||a.Legacy.LocalGB!=localGB||a.Legacy.PublishedSHA!=h||config.LegacyPartitionPending(path){return errors.New("existing completed migration differs")}
   return noLegacyStatic(a.Token)
  }
  staged,e:=prepareLegacyCutover(ctx,dir,path,id,operation,localGB,time.Now());if e!=nil{return e};j=&staged
  cfg,e:=config.LoadFrom(path);if e!=nil{return e}
  if e=checkInstalledLegacyRuntime(ctx,cfg,j);e!=nil{return e}
  if e=proveOriginalLegacyStatic(ctx,cfg,j);e!=nil{return e}
 }
 if j.Publication==nil{
  if _,e=applyStagedLegacyPartition(ctx,dir,path,id,operation,time.Now());e!=nil{return e}
 }
 return finishStagedLegacyCutover(ctx,dir,path,id,operation,installedLegacyPublicationRuntime(),time.Now())
}

func newLegacyMigrationCommand(dir *string,cancel bool)*cobra.Command{
 var id,operation string;var localGB int64;var confirm bool
 name,short:="migrate-legacy","Migrate an eligible local native account to the verified shared subscription (forward recovery uses the same operation)"
 if cancel{name,short="cancel-legacy-stage","Cancel an exact legacy stage only before any partition or remote allocation"}
 c:=&cobra.Command{Use:name,Short:short,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if !confirm{return errors.New("explicit --confirm required; review nodes plan-legacy first")}
  if *dir!=managerRoot||os.Geteuid()!=0||!federation.ID(id)||!federation.ID(operation){return errors.New("installed coordinator and exact account/operation required")}
  if cancel{
   if e:=cancelUnpartitionedLegacyCutover(c.Context(),*dir,config.DefaultConfigFile,id,operation);e!=nil{return e}
   fmt.Fprintln(c.OutOrStdout(),"Unpartitioned stage cancelled; local account, credentials and limit retained.")
   return nil
  }
  if e:=runInstalledLegacyMigration(c.Context(),*dir,id,operation,localGB);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Legacy shared authority committed; existing subscription URL retained. Check nodes status for available and reserved quota.")
  return nil
 }}
 c.Flags().StringVar(&id,"account","","Existing account ID");_ = c.MarkFlagRequired("account")
 c.Flags().StringVar(&operation,"operation","","Unique lowercase 32-hex operation ID; reuse exactly for recovery");_ = c.MarkFlagRequired("operation")
 if !cancel{c.Flags().Int64Var(&localGB,"local-gb",0,"GiB reserved for local native account");_ = c.MarkFlagRequired("local-gb")}
 c.Flags().BoolVar(&confirm,"confirm",false,"Explicit confirmation of this operation")
 return c
}
