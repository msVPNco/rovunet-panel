package cmd

import (
 "context"
 "errors"
 "fmt"
 "path/filepath"
 "io"
 "os"
 "strings"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/transport"
 "github.com/msVPNco/rovunet-panel/internal/menu"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/msVPNco/rovunet-panel/internal/vpsbootstrap"
)

// A read-only view. A missing directory is the only initialization state;
// incomplete/corrupt state is never silently treated as a fresh coordinator.
func vpsMenuSnapshot(dir string,now time.Time)(menu.VPSState,error){
 var view menu.VPSState
 if _,e:=os.Lstat(dir);os.IsNotExist(e){return view,nil}else if e!=nil{return view,e}
 if e:=secureDirectory(dir);e!=nil{return view,e}
 l,_,e:=loadManager(dir);if e!=nil{return view,e}
 view.Initialized=true
 if dir==managerRoot{if cfg,e:=config.Load();e==nil{view.FrontTag,view.FrontState=vpsInstalledFront(cfg)}}
 legacyPath:="";if dir==managerRoot{legacyPath=config.DefaultConfigFile}
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 blocked,_:=observeLegacyAccounts(ctx,l,legacyPath)
 index:=map[string]int{}
 for _,n:=range l.Nodes{
  state:=n.Health;if state==""{state="unverified"};if state=="ready"&&!n.Ready(now){state="stale"};if n.Retired{state="retired"}
  host:=n.Host;if !hostSyntax.MatchString(host){host="(invalid address)"}
  index[n.ID]=len(view.Rows)
  view.Rows=append(view.Rows,menu.VPSRow{ID:n.ID,Host:host,Country:"--",State:state,Retired:n.Retired})
 }
 for _,a:=range l.Accounts{
  row:=menu.VPSAccountRow{ID:a.ID,Name:a.Name,Expires:time.Unix(a.Expires,0).UTC().Format(time.RFC3339),QuotaGB:a.QuotaGB,ReservedGB:a.ReservedGB(),UsedBytes:a.Confirmed(),PendingBytes:a.Pending(),Revoked:a.Revoked,Expired:a.Expires<=now.Unix(),AllNodes:a.Auto!=nil&&a.Auto.AllNodes}
  if a.Legacy!=nil{row.LegacyState="verified";if !a.Legacy.Ready{row.LegacyState="staged"}else if blocked[a.ID]{row.LegacyState="unavailable"};row.LocalGB=a.Legacy.LocalGB}
  view.Accounts=append(view.Accounts,row)
  occupied:=map[string]bool{}
  for _,g:=range a.Grants{
   row:=&view.Rows[index[g.Grant.Node]]
   if g.State!="closed"{row.ReservedGB+=g.Grant.GB;occupied[g.Grant.Node]=true}
   if g.State=="closing"{row.ClosingGB+=g.Grant.GB}
   if g.Last!=nil&&g.Last.Country!=""{
    if row.Country=="--"{row.Country=g.Last.Country}else if row.Country!=g.Last.Country{row.Country="?"}
   }
  }
  if a.Auto==nil||a.Revoked||a.Expires<=now.Unix()||a.AvailableGB()>0{continue}
  for _,n:=range l.Nodes{
   if !n.Ready(now)||occupied[n.ID]{continue}
   eligible:=a.Auto.AllNodes
   for _,id:=range a.Auto.Nodes{if id==n.ID{eligible=true}}
   if eligible{view.UnfundedAccounts++;break}
  }
 }
 return view,nil
}

// Reuse the canonical CLI implementation, not a second SSH/install path.
// These arguments never contain a password. The actual command uses the
// existing no-echo /dev/tty callback once, after independent host pinning.
func runVPSMenuCommand(ctx context.Context,dir string,args ...string)error{
 c:=sharedNodesCommand()
 c.SilenceErrors=true;c.SilenceUsage=true
 c.SetOut(io.Discard);c.SetErr(io.Discard)
 c.SetArgs(append([]string{"--dir",dir},args...))
 return c.ExecuteContext(ctx)
}
func sharedVPSMenuOperations(dir string)menu.VPSOperations{
 root:=func()error{if os.Geteuid()!=0{return errors.New("VPS management requires root")};return nil}
 boundedSync:=func()error{
  if e:=root();e!=nil{return e}
  ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute);defer cancel()
  return reconcile(ctx,dir,sshNode)
 }
 return menu.VPSOperations{
  List:func()(menu.VPSState,error){if e:=root();e!=nil{return menu.VPSState{},e};return vpsMenuSnapshot(dir,time.Now())},
  StandbyStatus:func()menu.VPSStandbyStatus{if root()!=nil{return menu.VPSStandbyStatus{Role:"unavailable"}};return menuStandbyStatus(dir)},
  StandbySetup:func(profile,key string)error{return setupMenuStandby(dir,profile,key)},
  Init:func()error{
   if e:=root();e!=nil{return e}
   if menuStandbyStatus(dir).Role!="none"{return errors.New("standby or existing coordinator state prevents initialization")}
   state,e:=vpsMenuSnapshot(dir,time.Now());if e!=nil||state.Initialized{return errors.New("coordinator already present or inaccessible")}
   return runVPSMenuCommand(context.Background(),dir,"init")
  },
  Add:func(a menu.VPSAdd)error{
   if e:=root();e!=nil{return e}
   // Equals form prevents a user-supplied value from becoming a flag.
   for _,v:=range []string{a.IP,a.Fingerprint,a.Domain,a.Email,a.SHA256,a.CandidateFile}{if strings.ContainsAny(v,"\r\n\x00"){return errors.New("invalid menu field")}}
   args:=[]string{"onboard-native","--ip="+a.IP,"--fingerprint="+a.Fingerprint,"--domain="+a.Domain,"--acme-email="+a.Email,"--sha256="+a.SHA256}
   if a.CandidateFile!=""{args=append(args,"--candidate-file="+a.CandidateFile)}
   return runVPSMenuCommand(context.Background(),dir,args...)
  },
  Remove:func(id string)error{
   if e:=root();e!=nil{return e}
   return managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Retire(id)})
  },
  Sync:boundedSync,
  InstallService:func()error{if e:=root();e!=nil{return e};ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute);defer cancel();return installCoordinatorService(ctx,dir)},
  ActivateFront:func(tag string,recover bool)error{
   if e:=root();e!=nil{return e}
   command:="activate-subscription";if recover{command="recover-subscription"}
   return runVPSMenuCommand(context.Background(),dir,command,"--front="+tag,"--confirm")
  },
  CreateAccount:func(a menu.VPSAccountCreate)(string,error){if e:=root();e!=nil{return "",e};return createVPSAccount(dir,a,time.Now())},
  AccountLinks:func(id string)([]string,error){if e:=root();e!=nil{return nil,e};ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel();return verifiedVPSAccountLinks(ctx,dir,id)},
  RevokeAccount:func(id string)error{if e:=root();e!=nil{return e};return managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Revoke(id)})},
  RenewAccount:func(id string,gb int64,days int)error{
   if e:=root();e!=nil{return e};if days<1||days>3650{return errors.New("invalid validity days")}
   now:=time.Now();return managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Renew(id,gb,now.Add(time.Duration(days)*24*time.Hour),now)})
  },
  LegacyAudit:func()(menu.VPSLegacyAudit,error){
   if e:=root();e!=nil{return menu.VPSLegacyAudit{},e};if dir!=managerRoot{return menu.VPSLegacyAudit{},errors.New("canonical installed coordinator required")}
   cfg,e:=config.Load();if e!=nil{return menu.VPSLegacyAudit{},e};l,_,e:=loadManager(dir);if e!=nil{return menu.VPSLegacyAudit{},e};return legacyVPSAudit(cfg,l),nil
  },
  LegacyInventory:func()([]menu.VPSLegacyRow,*menu.VPSLegacyPlan,error){
   if e:=root();e!=nil{return nil,nil,e};if dir!=managerRoot{return nil,nil,errors.New("canonical installed coordinator required")}
   j,e:=readLegacyCutover(dir);if e!=nil{return nil,nil,e}
   if j!=nil{s:=j.Stage;return nil,&menu.VPSLegacyPlan{ID:s.Account,Operation:s.Operation,Expires:time.Unix(s.Expires,0).UTC().Format(time.RFC3339),TotalGB:s.TotalGB,LocalGB:s.LocalGB,RemoteGB:s.TotalGB-s.LocalGB,Confirmed:s.Confirmed},nil}
   cfg,e:=config.Load();if e!=nil||config.LegacyPartitionPending(config.DefaultConfigFile){return nil,nil,errors.New("installed legacy state unavailable")}
   var rows []menu.VPSLegacyRow
   for _,u:=range cfg.Users{if u.QuotaGB>1&&u.SQLiteMeter!=nil&&u.SharedLegacyOperation==""&&!u.Donation&&u.FederationGrant==""&&federation.ID(u.AccountID){rows=append(rows,menu.VPSLegacyRow{ID:u.AccountID,Name:u.Username,TotalGB:int64(u.QuotaGB)})}}
   return rows,nil,nil
  },
  LegacyPlan:func(id string,gb int64)(menu.VPSLegacyPlan,error){
   var view menu.VPSLegacyPlan
   if e:=root();e!=nil{return view,e};if dir!=managerRoot{return view,errors.New("canonical installed coordinator required")}
   j,e:=readLegacyCutover(dir);if e!=nil||j!=nil{return view,errors.New("migration pending")}
   cfg,e:=config.Load();if e!=nil||cfg.SharedSubscriptionFront==""||cfg.ValidateImported()!=nil||config.LegacyPartitionPending(config.DefaultConfigFile){return view,errors.New("installed shared front unavailable")}
   l,_,e:=loadManager(dir);if e!=nil{return view,e}
   ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
   p,e:=planLegacyMigration(ctx,cfg,l,id,gb,time.Now());if e!=nil{return view,e}
   if e=cfg.VerifyCurrentSnapshot();e!=nil{return view,e}
   return menu.VPSLegacyPlan{ID:p.Account,Operation:sharedquota.ID(),Expires:time.Unix(p.Expires,0).UTC().Format(time.RFC3339),TotalGB:p.TotalGB,LocalGB:p.LocalGB,RemoteGB:p.RemoteGB,Confirmed:p.Baseline.Confirmed},nil
  },
  LegacyMigrate:func(p menu.VPSLegacyPlan)error{
   if e:=root();e!=nil{return e}
   return runVPSMenuCommand(context.Background(),dir,"migrate-legacy","--account="+p.ID,"--operation="+p.Operation,fmt.Sprintf("--local-gb=%d",p.LocalGB),"--confirm")
  },
  LegacyCancel:func(p menu.VPSLegacyPlan)error{
   if e:=root();e!=nil{return e}
   return runVPSMenuCommand(context.Background(),dir,"cancel-legacy-stage","--account="+p.ID,"--operation="+p.Operation,"--confirm")
  },
  Check:func()error{return vpsbootstrap.InteractiveCheck(context.Background())},
 }
}

func vpsInstalledFront(cfg *config.Config)(string,string){
 if cfg.ValidateImported()!=nil{return "",""}
 for _,t:=range cfg.Tunnels{
  if !t.Enabled||t.Transport!=config.TransportNaive||t.Naive==nil||t.Domain==""{continue}
  if config.ValidateTagName(t.Tag)!=nil{return "",""}
  if config.SharedFrontPublicationPending(cfg.Path()){return t.Tag,"pending"}
  if cfg.SharedSubscriptionFront==t.Tag{return t.Tag,"enabled"}
  if cfg.SharedSubscriptionFront==""&&!cfg.SubscriptionV2&&!cfg.Warp.Enabled{return t.Tag,"disabled"}
  return t.Tag,"unavailable"
 }
 return "",""
}
func createVPSAccount(dir string,a menu.VPSAccountCreate,now time.Time)(string,error){
 if a.Days<1||a.Days>3650{return "",errors.New("invalid validity days")}
 var id string
 e:=managerEdit(dir,func(l *sharedquota.Ledger)error{
  var e error;id,e=l.CreateAllNodes(a.Name,a.GB,1,now.Add(time.Duration(a.Days)*24*time.Hour),now);return e
 })
 if e!=nil{return "",e};return id,nil
}
// Only an explicit link request prints a token. Prove the selected account's
// exact resources through trusted local HTTPS, not just another account.
func verifiedVPSAccountLinks(ctx context.Context,dir,id string)([]string,error){
 if dir!=managerRoot||!federation.ID(id){return nil,errors.New("invalid installed account request")}
 cfg,e:=config.Load();if e!=nil{return nil,e};tag,state:=vpsInstalledFront(cfg)
 if state!="enabled"{return nil,errors.New("shared HTTPS front not enabled")}
 t:=cfg.GetTunnel(tag)
 if e=exactCoordinatorUnit(coordinatorUnitPath,coordinatorUnitBody());e!=nil{return nil,e}
 if e=verifyCoordinatorRunning(ctx);e!=nil{return nil,e}
 if e=checkInstalledSharedFront(ctx,tag,t.Domain,filepath.Join(config.TunnelDir(tag),"Caddyfile"));e!=nil{return nil,e}
 l,_,e:=loadManager(dir);if e!=nil{return nil,e};a:=l.Account(id)
 if a==nil||a.Revoked||a.Expires<=time.Now().Unix()||!federation.ID(a.Token){return nil,errors.New("account is not active")}
 base:=fmt.Sprintf("https://%s/sub/%s",t.Domain,a.Token)
 if a.Legacy!=nil{
  obs,e:=inspectLegacyLocal(ctx,config.DefaultConfigFile,a,false);if e!=nil{return nil,errors.New("combined legacy authority unavailable")}
  if handlers.SubscriptionURL(obs.cfg,*obs.user)!=base+".json"||handlers.WindowsSubscriptionURL(obs.cfg,*obs.user)!=base+".windows.json"{return nil,errors.New("existing subscription address differs")}
 }else if owns,e:=legacyOwnsSubscriptionToken(config.DefaultConfigFile,a.Token);e!=nil||owns{return nil,errors.New("subscription authority conflict")}
 public,local,done:=sharedFrontProbeClients(t.Domain);defer done()
 for _,suffix:=range sharedFrontProbeSuffixes{
  if _,e=os.Lstat(filepath.Join(transport.SubscriptionDir,"sub",a.Token+suffix));!os.IsNotExist(e){return nil,errors.New("static subscription collision")}
  direct,e:=readSharedFrontResponse(ctx,local,"http://"+coordinatorListen,a.Token,suffix);if e!=nil{return nil,e}
  routed,e:=readSharedFrontResponse(ctx,public,"https://"+t.Domain,a.Token,suffix);if e!=nil{return nil,e}
  status:=strings.Contains(suffix,".status.")
  if e=verifySharedFrontProxyResponse(direct,routed,true,status);e!=nil{return nil,e}
  if a.Legacy!=nil{
   latest,_,e:=loadManager(dir);if e!=nil{return nil,e};platform:="android";if strings.HasPrefix(suffix,".windows"){platform="windows"}
   expected,e:=combinedLegacyResponse(ctx,config.DefaultConfigFile,latest,id,platform,status,time.Now());if e!=nil{return nil,e}
   proof:=sharedFrontResponse{status:200,body:expected,noStore:true,nosniff:true}
   if e=verifySharedFrontProxyResponse(routed,proof,true,status);e!=nil{return nil,e}
  }
 }
 if e=cfg.WithCurrentFile(func()error{return nil});e!=nil{return nil,e}
 if config.SharedFrontPublicationPending(cfg.Path()){return nil,errors.New("front transition pending")}
 return []string{base+".json",base+".windows.json"},nil
}
// Structural inventory only. A meter binding isn't proof of valid usage.
// Never print credentials or mutate legacy accounts, even with conflicts.
func legacyVPSAudit(cfg *config.Config,l *sharedquota.Ledger)menu.VPSLegacyAudit{
 result:=menu.VPSLegacyAudit{Active:len(cfg.Users),Archived:len(cfg.Archived)}
 ids,tokens,periods:=map[string]bool{},map[string]bool{},map[string]bool{}
 for _,a:=range l.Accounts{ids[a.ID]=true;tokens[a.Token]=true;periods[a.Period]=true}
 check:=func(u config.UserConfig){
  if !federation.ID(u.AccountID)||!federation.ID(u.SubToken)||!federation.ID(u.PeriodID)||ids[u.AccountID]||tokens[u.SubToken]||periods[u.PeriodID]{result.IdentityConflict++}
  ids[u.AccountID]=true;tokens[u.SubToken]=true;periods[u.PeriodID]=true
 }
 for _,u:=range cfg.Users{
  check(u)
  if u.QuotaGB<=0||u.Donation||u.FederationGrant!=""{result.UnlimitedOrSpecial++}else if u.SQLiteMeter!=nil{result.BoundFinite++}else{result.UnboundFinite++}
 }
 for _,u:=range cfg.Archived{check(u.UserConfig)}
 return result
}
