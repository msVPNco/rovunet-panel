package cmd

import (
 "context"
 "errors"
 "io"
 "os"
 "strings"
 "time"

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
 index:=map[string]int{}
 for _,n:=range l.Nodes{
  state:=n.Health;if state==""{state="unverified"};if state=="ready"&&!n.Ready(now){state="stale"};if n.Retired{state="retired"}
  host:=n.Host;if !hostSyntax.MatchString(host){host="(invalid address)"}
  index[n.ID]=len(view.Rows)
  view.Rows=append(view.Rows,menu.VPSRow{ID:n.ID,Host:host,Country:"--",State:state,Retired:n.Retired})
 }
 for _,a:=range l.Accounts{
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
  Init:func()error{
   if e:=root();e!=nil{return e}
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
  Check:func()error{return vpsbootstrap.InteractiveCheck(context.Background())},
 }
}
