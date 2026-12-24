package cmd

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/subtle"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net"
 "net/http"
 "os"
 "os/exec"
 "os/signal"
 "path/filepath"
 "regexp"
 "strconv"
 "strings"
 "syscall"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
)

const nodeRoot="/var/lib/rovunet-quota/federation-node"
const managerRoot="/var/lib/rovunet-quota/federation-manager"
func secureDirectory(dir string)error{
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir{return errors.New("absolute canonical private directory required")}
 if e:=os.MkdirAll(dir,0700);e!=nil{return e}
 resolved,e:=filepath.EvalSymlinks(dir);if e!=nil||resolved!=dir{return errors.New("symlinked state directory")}
 st,e:=os.Lstat(dir);if e!=nil{return e};owner,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||owner.Uid!=uint32(os.Geteuid())||!st.IsDir()||st.Mode().Perm()&0077!=0{return errors.New("state directory must be private and owner controlled")}
 // Reject writable shared ancestors, except sticky root-owned temporary roots
 // (needed only for isolated tests; production defaults are /var/lib).
 for parent:=filepath.Dir(dir);parent!="/";parent=filepath.Dir(parent){
  p,e:=os.Lstat(parent);if e!=nil{return e};o,ok:=p.Sys().(*syscall.Stat_t)
  if !ok||!p.IsDir()||(o.Uid!=0&&o.Uid!=uint32(os.Geteuid()))||p.Mode().Perm()&0022!=0&&p.Mode()&os.ModeSticky==0{return errors.New("unsafe state directory ancestor")}
 }
 return nil
}
func lockDirectory(dir string)(func(),error){
 return lockDirectoryContext(context.Background(),dir)
}
func lockDirectoryContext(ctx context.Context,dir string)(func(),error){
 if e:=ctx.Err();e!=nil{return nil,e}
 if e:=secureDirectory(dir);e!=nil{return nil,e}
 f,e:=os.OpenFile(filepath.Join(dir,"write.lock"),os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW,0600);if e!=nil{return nil,e}
 st,e:=f.Stat();if e!=nil{f.Close();return nil,e};o,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||o.Uid!=uint32(os.Geteuid())||o.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()&0077!=0{f.Close();return nil,errors.New("invalid lock file")}
 for{
  if e=ctx.Err();e!=nil{f.Close();return nil,e}
  e=syscall.Flock(int(f.Fd()),syscall.LOCK_EX|syscall.LOCK_NB)
  if e==nil{break}
  if e!=syscall.EWOULDBLOCK&&e!=syscall.EAGAIN&&e!=syscall.EINTR{f.Close();return nil,e}
  timer:=time.NewTimer(50*time.Millisecond)
  select{case <-ctx.Done():timer.Stop();f.Close();return nil,ctx.Err();case <-timer.C:}
 }
 unlock:=func(){_ = syscall.Flock(int(f.Fd()),syscall.LOCK_UN);f.Close()}
 if e=ctx.Err();e!=nil{unlock();return nil,e}
 return unlock,nil
}
func atomicJSON(path string,v any)error{
 b,e:=json.Marshal(v);if e!=nil{return e};if len(b)>sharedquota.MaxState{return errors.New("state exceeds size limit")}
 return safefile.Write(path,b,0600)
}
func readSeed(path string)(ed25519.PrivateKey,error){
 b,e:=privateRead(path,ed25519.SeedSize);if e!=nil||len(b)!=ed25519.SeedSize{return nil,errors.New("invalid private signing seed")};return ed25519.NewKeyFromSeed(b),nil
}
func newSeed(path string)(ed25519.PrivateKey,error){
 _,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{return nil,e}
 if e=privateCreate(path,priv.Seed());e!=nil{return nil,e};return priv,nil
}
type fileJournal struct{dir string}
func (j fileJournal) Load(id string)(*sharedquota.NodeRecord,error){
 if !federation.ID(id){return nil,errors.New("invalid journal ID")}
 path:=filepath.Join(j.dir,id+".json")
 if _,e:=os.Lstat(path);os.IsNotExist(e){return nil,nil}else if e!=nil{return nil,e}
 b,e:=privateRead(path,sharedquota.MaxWire);if e!=nil{return nil,e}
 var rec sharedquota.NodeRecord
 if sharedquota.Strict(b,&rec)!=nil||rec.Grant.ID!=id||rec.Grant.Validate()!=nil{return nil,errors.New("invalid node journal")}
 return &rec,nil
}
func (j fileJournal) Save(r sharedquota.NodeRecord)error{
 if r.Grant.Validate()!=nil{return errors.New("invalid journal grant")};return atomicJSON(filepath.Join(j.dir,r.Grant.ID+".json"),r)
}
func loadManagerRaw(dir string)(*sharedquota.Ledger,ed25519.PrivateKey,error){
 on,e:=managerSuccessorPresence(dir);if e!=nil{return nil,nil,e};if on{return nil,nil,errors.New("successor has no legacy manager state")}
 key,e:=readSeed(filepath.Join(dir,"manager.key"));if e!=nil{return nil,nil,e}
 raw,e:=privateRead(filepath.Join(dir,"ledger.json"),sharedquota.MaxState);if e!=nil{return nil,nil,e}
 var l sharedquota.Ledger
 if sharedquota.Strict(raw,&l)!=nil||l.Validate()!=nil||l.Controller!=sharedquota.BindingID(key.Public().(ed25519.PublicKey)){return nil,nil,errors.New("invalid coordinator state or identity")}
 return &l,key,nil
}
func loadManager(dir string)(*sharedquota.Ledger,ed25519.PrivateKey,error){
 successor,e:=loadManagerSuccessor(dir);if e!=nil{return nil,nil,e}
 if successor!=nil{return successor.read(dir)}
 key,e:=readSeed(filepath.Join(dir,"manager.key"));if e!=nil{return nil,nil,e}
 p,e:=loadManagerReplica(dir,key);if e!=nil{return nil,nil,e};if p==nil{return loadManagerRaw(dir)}
 l,e:=p.ReadCommitted(dir);if e!=nil{return nil,nil,e}
 if e=validateManagerStandbyLedger(dir,l);e!=nil{return nil,nil,e};return l,key,nil
}
// The existing coordinator write.lock must cover every mutation and remote
// side effect. With standby intent present, no direct ledger write is allowed.
func saveManager(dir string,l *sharedquota.Ledger)error{
 return saveManagerContext(context.Background(),dir,l)
}
func saveManagerContext(ctx context.Context,dir string,l *sharedquota.Ledger)error{
 if l==nil{return errors.New("missing coordinator ledger")}
 if e:=l.Validate();e!=nil{return e}
 on,e:=managerStandbyPresence(dir);if e!=nil{return e}
 if !on{return atomicJSON(filepath.Join(dir,"ledger.json"),l)}
 successor,e:=loadManagerSuccessor(dir);if e!=nil{return e}
 if successor!=nil{
  before,_,x:=successor.read(dir);if x!=nil{return x}
  if x=successor.validate(dir,l);x!=nil{return x}
  return successor.journal.Commit(ctx,successor.dir,before,l)
 }
 key,e:=readSeed(filepath.Join(dir,"manager.key"));if e!=nil{return e}
 p,e:=loadManagerReplica(dir,key);if e!=nil{return e};if p==nil{return errors.New("standby primary profile disappeared")}
 before,e:=p.ReadCommitted(dir);if e!=nil{return e}
 if e=validateManagerStandbyLedger(dir,before);e!=nil{return e}
 if e=validateManagerStandbyLedger(dir,l);e!=nil{return e}
 return p.Commit(ctx,dir,before,l)
}
// saveManagerWhenChanged is only for observations / internal no-op plans.
// The initial sync barrier and every mutating node request retain the
// unconditional exact durable replication barrier.
func saveManagerWhenChanged(ctx context.Context,dir string,l *sharedquota.Ledger)error{
 on,e:=managerStandbyPresence(dir);if e!=nil{return e}
 if !on{return saveManagerContext(ctx,dir,l)}
 before,_,e:=loadManager(dir);if e!=nil{return e}
 old,e:=json.Marshal(before);if e!=nil{return e};next,e:=json.Marshal(l);if e!=nil{return e}
 if bytes.Equal(old,next){return nil}
 return saveManagerContext(ctx,dir,l)
}

func managerEdit(dir string,fn func(*sharedquota.Ledger)error)error{
 release,e:=lockDirectory(dir);if e!=nil{return e};defer release()
 l,_,e:=loadManagerForMutation(context.Background(),dir);if e!=nil{return e};if e=fn(l);e!=nil{return e};return saveManager(dir,l)
}
var hostSyntax=regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:-]{0,253}$`)
func validSSH(n sharedquota.Node)error{
 if !hostSyntax.MatchString(n.Host)||n.Port<1||n.Port>65535||!filepath.IsAbs(n.SSHKey)||!filepath.IsAbs(n.KnownHosts){return errors.New("invalid SSH node address or file path")}
 if _,e:=privateRead(n.SSHKey,128*1024);e!=nil{return errors.New("SSH key must be owner-only")}
 if _,e:=privateRead(n.KnownHosts,128*1024);e!=nil{return errors.New("known_hosts must be owner-only")}
 return nil
}
type boundedBuffer struct{bytes.Buffer}
func (b *boundedBuffer) Write(p []byte)(int,error){if len(p)>sharedquota.MaxWire-b.Len(){return 0,errors.New("node response too large")};return b.Buffer.Write(p)}
func sshNode(ctx context.Context,n sharedquota.Node,raw []byte)([]byte,error){
 if e:=validSSH(n);e!=nil{return nil,e}
 ctx,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
 args:=[]string{"-F","/dev/null","-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+n.KnownHosts,"-o","GlobalKnownHostsFile=/dev/null","-o","IdentitiesOnly=yes","-o","IdentityAgent=none","-o","BatchMode=yes","-o","PreferredAuthentications=publickey","-o","PubkeyAuthentication=yes","-o","KbdInteractiveAuthentication=no","-o","PasswordAuthentication=no","-o","UpdateHostKeys=no","-o","ForwardAgent=no","-o","RequestTTY=no","-o","ConnectTimeout=8","-o","ClearAllForwardings=yes","-o","LogLevel=ERROR","-i",n.SSHKey,"-p",strconv.Itoa(n.Port),"root@"+n.Host,"/usr/local/bin/rovunet nodes agent"}
 c:=exec.CommandContext(ctx,"ssh",args...);c.Stdin=bytes.NewReader(raw);var out boundedBuffer;c.Stdout=&out;c.Stderr=io.Discard
 if e:=c.Run();e!=nil{return nil,fmt.Errorf("node SSH operation failed; allocation remains reserved")}
 return out.Bytes(),nil
}
type nodeTransport func(context.Context,sharedquota.Node,[]byte)([]byte,error)
// One lock is held for an entire reconciliation. The reservation is durable
// before sending an open; a lost reply never frees it. Each successful reply
// is independently committed before another remote side effect.
func reconcile(ctx context.Context,dir string,transport nodeTransport)error{
 path:="";if dir==managerRoot{path=config.DefaultConfigFile}
 return reconcileWithLegacyPath(ctx,dir,path,transport)
}
func reconcileWithLegacyPath(ctx context.Context,dir,legacyPath string,transport nodeTransport)error{
 return reconcileWithSuccessorTransport(ctx,dir,legacyPath,transport,sharedquota.SendSuccessorNode)
}
func reconcileWithSuccessorTransport(ctx context.Context,dir,legacyPath string,transport nodeTransport,epochTransport successorNodeTransport)error{
 release,e:=lockDirectoryContext(ctx,dir);if e!=nil{return e};defer release()
 l,key,e:=loadManagerForMutation(ctx,dir);if e!=nil{return e}
 successor,e:=loadManagerSuccessor(dir);if e!=nil{return e}
 var problems []error
 blocked,localErr:=observeLegacyAccounts(ctx,l,legacyPath)
 if localErr!=nil{problems=append(problems,localErr)}
 // Commit verified local observations before any network effect.
 if e=saveManagerContext(ctx,dir,l);e!=nil{return e}
 record:=func(id string,ready bool)error{
  if e:=l.RecordHealth(id,ready,time.Now());e!=nil{return e}
  return saveManagerWhenChanged(ctx,dir,l)
 }
 // Check the actual pinned node before assigning or refreshing a grant.
 for i:=range l.Nodes{
  if ctx.Err()!=nil{return ctx.Err()}
  n:=l.Nodes[i];if n.Retired{continue}
  var e error
  if successor!=nil{
   var raw,reply []byte
   raw,e=successor.journal.Epoch.NewNodeReadinessRequest(n.ID,key,time.Now())
   if e==nil{reply,e=successor.send(ctx,n,raw,epochTransport)}
   if e==nil{e=successor.journal.Epoch.VerifyNodeReadiness(n.ID,raw,reply,time.Now())}
  }else{e=verifyNodeReadiness(ctx,n,key,transport)}
  if e!=nil{problems=append(problems,fmt.Errorf("node %s readiness unavailable",n.ID))}
  if e=record(n.ID,e==nil);e!=nil{return e}
 }
 if e=l.RebalanceReadyExcept(time.Now(),blocked);e!=nil{return e};if e=saveManagerWhenChanged(ctx,dir,l);e!=nil{return e}
 for i:=range l.Accounts{
  for j:=range l.Accounts[i].Grants{
   if ctx.Err()!=nil{return ctx.Err()}
   a:=&l.Accounts[i];g:=&a.Grants[j]
   if g.State=="closed"{continue}
   q,e:=l.Request(a.ID,g.Grant.ID,time.Now());if e!=nil{return e}
   // Even inspect can complete an earlier node closure. Keep every
   // agent request synchronous, including unchanged ledger bytes.
   if e=saveManagerContext(ctx,dir,l);e!=nil{return e}
   n:=l.Node(q.Grant.Node)
   // An unverifiable local partition must not open even an already
   // reserved pending grant; inspect and signed closure are still allowed.
   if q.Action=="open"&&blocked[a.ID]{continue}
   // Even an unhealthy node may return a valid final closure. Never
   // reclaim its reservation simply because we cannot reach it.
   if q.Action!="close"&&!n.Ready(time.Now()){problems=append(problems,fmt.Errorf("node %s grant unavailable",n.ID));continue}
   var raw,reply []byte
   if successor!=nil{
    raw,e=successor.journal.AuthorizeNodeRequest(successor.dir,q,time.Now());if e!=nil{return e}
    reply,e=successor.send(ctx,*n,raw,epochTransport)
   }else{
    raw,e=sharedquota.Sign(q,key);if e!=nil{return e}
    reply,e=transport(ctx,*n,raw)
   }
   if e!=nil{problems=append(problems,fmt.Errorf("node %s grant %s pending",n.ID,g.Grant.ID));if e=record(n.ID,false);e!=nil{return e};continue}
   var r sharedquota.Report
   if e=sharedquota.Verify(reply,ed25519.PublicKey(n.PublicKey),&r);e!=nil{problems=append(problems,errors.New("node signature rejected"));if e=record(n.ID,false);e!=nil{return e};continue}
   previous:=*g;revision:=a.Revision
   if e=l.Apply(q,r,time.Now());e!=nil{*g=previous;a.Revision=revision;problems=append(problems,e);if e=record(n.ID,false);e!=nil{return e};continue}
   if e=saveManagerContext(ctx,dir,l);e!=nil{return e}
  }
 }
 if e=l.RebalanceReadyExcept(time.Now(),blocked);e!=nil{return e};if e=saveManagerWhenChanged(ctx,dir,l);e!=nil{return e}
 return errors.Join(problems...)
}
func subscriptionHandler(dir string)http.Handler{
 legacyPath:="";if dir==managerRoot{legacyPath=config.DefaultConfigFile}
 return subscriptionHandlerWithLegacy(dir,legacyPath)
}
func subscriptionHandlerWithLegacy(dir,legacyPath string)http.Handler{
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Cache-Control","no-store");w.Header().Set("X-Content-Type-Options","nosniff")
  if r.Method!="GET"||r.URL.RawQuery!=""||r.URL.RawPath!=""||!strings.HasPrefix(r.URL.Path,"/sub/"){http.NotFound(w,r);return}
  rest:=strings.TrimPrefix(r.URL.Path,"/sub/")
  var token,platform string;status:=false
  for _,suffix:=range []string{".windows.status.json",".status.json",".windows.json",".json"}{
   if strings.HasSuffix(rest,suffix){token=strings.TrimSuffix(rest,suffix);platform="android";if strings.HasPrefix(suffix,".windows"){platform="windows"};status=strings.Contains(suffix,"status");break}
  }
  if !federation.ID(token){http.NotFound(w,r);return}
  l,_,e:=loadManager(dir);if e!=nil{http.Error(w,"coordinator unavailable",http.StatusServiceUnavailable);return}
  for _,a:=range l.Accounts{
   if subtle.ConstantTimeCompare([]byte(token),[]byte(a.Token))!=1{continue}
   // Only the dedicated exact local+remote resolver can serve a finalized
   // migrated account. Staged tokens never disclose remote-only resources.
   if a.Legacy!=nil{
    if legacyPath==""{http.NotFound(w,r);return}
    var b []byte
    if !a.Legacy.Ready{
     // The only staged response is the exact post-retirement probe; it
     // cannot allocate or expose any remote grant. Other stages stay 404.
     j,err:=readLegacyCutover(dir)
     if err!=nil||j==nil||j.Publication==nil||j.Stage.Account!=a.ID{http.NotFound(w,r);return}
     b,e=previewLegacyPublication(r.Context(),legacyPath,l,j,a.ID,platform,status,time.Now())
    }else{
     b,e=combinedLegacyResponse(r.Context(),legacyPath,l,a.ID,platform,status,time.Now())
    }
    if e!=nil{http.Error(w,"combined subscription authority unavailable",http.StatusServiceUnavailable);return}
    w.Header().Set("Content-Type","application/json");_,_=w.Write(b);return
   }
   // Until a reviewed migration explicitly transfers authority, a token
   // still owned by an active or archived local account can never disclose
   // coordinator credentials, even when its static resource is absent.
   if legacyPath!=""{owned,err:=legacyOwnsSubscriptionToken(legacyPath,token);if err!=nil{http.Error(w,"subscription authority unavailable",http.StatusServiceUnavailable);return};if owned{http.NotFound(w,r);return}}
   var b []byte
   if status{b,e=json.Marshal(a.Status(l.Controller,time.Now()))}else{b,e=l.Feed(a.ID,platform,time.Now())}
   if e!=nil{http.NotFound(w,r);return};w.Header().Set("Content-Type","application/json");_,_=w.Write(b);return
  }
  http.NotFound(w,r)
 })
}
// Report changes in synchronization health without emitting node addresses,
// tokens, private file paths or an underlying transport error to service logs.
func runSharedSync(ctx context.Context, interval time.Duration, sync func(context.Context)error, report func(string)){
 failed:=false
 for ctx.Err()==nil{
  e:=sync(ctx)
  if ctx.Err()!=nil{return}
  if e!=nil&&!failed{report("Shared quota sync incomplete; unconfirmed reservations retained. Check nodes status and nodes sync.");failed=true}
  if e==nil&&failed{report("Shared quota sync recovered.");failed=false}
  timer:=time.NewTimer(interval)
  select{case <-ctx.Done():timer.Stop();return;case <-timer.C:}
 }
}
func serveShared(ctx context.Context,dir,listen string)error{
 on,e:=managerStandbyPresence(dir);if e!=nil{return e}
 interval:=time.Minute
 // Keep strictly inside the existing five-minute readiness TTL. Slow
 // sweeps can still expire routes; never extend that security bound.
 if on{interval=4*time.Minute}
 return serveSharedUsing(ctx,dir,listen,interval,func(c context.Context)error{return reconcile(c,dir,sshNode)},func(message string){fmt.Fprintln(os.Stderr,message)})
}
func serveSharedUsing(ctx context.Context,dir,listen string,interval time.Duration,sync func(context.Context)error,report func(string))error{
 addr,e:=net.ResolveTCPAddr("tcp",listen);if e!=nil||addr.IP==nil||!addr.IP.IsLoopback()||addr.Port==0{return errors.New("only an explicit loopback address and port are allowed")}
 // A configured primary with a pending transaction can start a private
 // listener so the sync worker can recover; HTTP remains fail-closed.
 successor,e:=loadManagerSuccessor(dir);if e!=nil{return e}
 if successor==nil{
  _,key,x:=loadManagerRaw(dir);if x!=nil{return x}
  if _,x=loadManagerReplica(dir,key);x!=nil{return x}
 }
 if e=ctx.Err();e!=nil{return e}
 // Bind before starting reconciliation. A failed startup must not reserve
 // quota, open remote grants, or attempt any remote operation.
 listener,e:=net.ListenTCP("tcp",addr);if e!=nil{return e};defer listener.Close()
 ctx,cancel:=context.WithCancel(ctx);defer cancel()
 s:=&http.Server{Handler:subscriptionHandler(dir),ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:20*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:8192}
 done:=make(chan struct{})
 go func(){defer close(done);runSharedSync(ctx,interval,sync,report)}()
 go func(){<-ctx.Done();stop,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel();_ = s.Shutdown(stop)}()
 e=s.Serve(listener)
 cancel();<-done
 if errors.Is(e,http.ErrServerClosed){return nil};return e
}
func sharedNodesCommand()*cobra.Command{
 var dir string
 group:=&cobra.Command{Use:"nodes",Short:"Manage shared finite subscription quota across enrolled nodes",PersistentPreRunE:func(*cobra.Command,[]string)error{if os.Geteuid()!=0{return errors.New("nodes requires root")};return nil}}
 group.PersistentFlags().StringVar(&dir,"dir",managerRoot,"Private coordinator directory")
 initManager:=&cobra.Command{Use:"init",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  unlock,e:=lockDirectory(dir);if e!=nil{return e};defer unlock()
  if e=requireNoManagerStandby(dir);e!=nil{return e}
  if _,e=os.Lstat(filepath.Join(dir,"ledger.json"));!os.IsNotExist(e){return errors.New("coordinator already initialized or state inaccessible")}
  key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{return e}
  pub:=key.Public().(ed25519.PublicKey);l:=sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(pub)}
  if e=saveManager(dir,&l);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"controller:",l.Controller,"public_key:",base64.StdEncoding.EncodeToString(pub));return nil
 }}
 var controllerKey string
 nodeInit:=&cobra.Command{Use:"node-init",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  pub,e:=base64.StdEncoding.DecodeString(controllerKey);if e!=nil||len(pub)!=32{return errors.New("valid coordinator public key required")}
  cfg,e:=config.Load();if e!=nil||!federation.ID(cfg.ServerID){return errors.New("node identity unavailable")}
  unlock,e:=lockDirectory(nodeRoot);if e!=nil{return e};defer unlock()
  // Never reset a node with any planned standby trust or authority fence.
  if e=sharedquota.RequireNodeUnfenced(nodeRoot);e!=nil{return e}
  if _,e=os.Lstat(filepath.Join(nodeRoot,sharedquota.NodeStandbyPinName));!os.IsNotExist(e){return errors.New("node standby trust already pinned; node-init is blocked")}
  // Never replace a pinned coordinator or a signing identity.
  pin:=filepath.Join(nodeRoot,"controller.pub")
  if _,e=os.Lstat(pin);os.IsNotExist(e){if e=privateCreate(pin,pub);e!=nil{return e}}else if e!=nil{return e}else{
   saved,e:=privateRead(pin,32);if e!=nil||!bytes.Equal(saved,pub){return errors.New("different controller already pinned")}
  }
  path:=filepath.Join(nodeRoot,"node.key")
  var key ed25519.PrivateKey
  if _,e=os.Lstat(path);os.IsNotExist(e){key,e=newSeed(path)}else if e==nil{key,e=readSeed(path)}
  if e!=nil{return e}
  if e=safefile.SyncDir(nodeRoot);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"node_id:",cfg.ServerID,"public_key:",base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)));return nil
 }}
 nodeInit.Flags().StringVar(&controllerKey,"controller-key","","Pinned coordinator public key (Base64)");_ = nodeInit.MarkFlagRequired("controller-key")
 agent:=&cobra.Command{Use:"agent",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  unlock,e:=lockDirectory(nodeRoot);if e!=nil{return e};defer unlock()
  cfg,e:=config.Load();if e!=nil{return e}
  pub,e:=privateRead(filepath.Join(nodeRoot,"controller.pub"),32);if e!=nil{return e}
  key,e:=readSeed(filepath.Join(nodeRoot,"node.key"));if e!=nil{return e}
  raw,e:=io.ReadAll(io.LimitReader(c.InOrStdin(),sharedquota.MaxWire+1));if e!=nil{return e}
  reply,e:=executeSharedNodeAgent(nodeRoot,cfg.ServerID,ed25519.PublicKey(pub),key,raw,handlers.FederatedNode{Cfg:cfg},func()error{
   return (handlers.FederatedNode{Cfg:cfg}).CheckReadiness(c.Context(),cfg.ServerID)
  },time.Now());if e!=nil{return e}
  _,e=c.OutOrStdout().Write(reply);return e
 }}
 var n sharedquota.Node;var nodeKey string;var enrollReady bool
 enroll:=&cobra.Command{Use:"enroll",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  pub,e:=base64.StdEncoding.DecodeString(nodeKey);if e!=nil||len(pub)!=32{return errors.New("invalid node public key")};n.PublicKey=pub
  if enrollReady{return enrollVerifiedNode(c.Context(),dir,n,sshNode)}
  if e=validSSH(n);e!=nil{return e};return managerEdit(dir,func(l *sharedquota.Ledger)error{return l.AddNode(n)})
 }}
 enroll.Flags().BoolVar(&enrollReady,"verify-ready",false,"Require signed node readiness before enrollment (candidate agent required)")
 enroll.Flags().StringVar(&n.ID,"node","","Node ID");enroll.Flags().StringVar(&n.Host,"host","","SSH hostname/IP");enroll.Flags().IntVar(&n.Port,"port",22,"SSH port")
 enroll.Flags().StringVar(&n.SSHKey,"ssh-key","","Private SSH key");enroll.Flags().StringVar(&n.KnownHosts,"known-hosts","","Verified pinned host keys");enroll.Flags().StringVar(&nodeKey,"public-key","","Pinned node Ed25519 public key")
 for _,f:=range []string{"node","host","ssh-key","known-hosts","public-key"}{_ = enroll.MarkFlagRequired(f)}
 var readyNode string
 ready:=&cobra.Command{Use:"verify-ready",Short:"Check an enrolled node's signed strict-quota readiness",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  l,key,e:=loadManager(dir);if e!=nil{return e}
  n:=l.Node(readyNode);if n==nil{return errors.New("node not enrolled")}
  successor,e:=loadManagerSuccessor(dir);if e!=nil{return e}
  if successor!=nil{
   raw,x:=successor.journal.Epoch.NewNodeReadinessRequest(n.ID,key,time.Now());if x!=nil{return x}
   reply,x:=successor.send(c.Context(),*n,raw,sharedquota.SendSuccessorNode);if x!=nil{return x}
   if x=successor.journal.Epoch.VerifyNodeReadiness(n.ID,raw,reply,time.Now());x!=nil{return x}
  }else if e=verifyNodeReadiness(c.Context(),*n,key,sshNode);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"node strict quota readiness verified");return nil
 }}
 ready.Flags().StringVar(&readyNode,"node","","Enrolled node ID");_ = ready.MarkFlagRequired("node")
 var name,account,node,grant string;var gb int64;var days int
 var createAll bool;var createChunk int64
 create:=&cobra.Command{Use:"create",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if days<1||days>3650{return errors.New("days must be between 1 and 3650")}
  if !createAll&&createChunk!=0{return errors.New("--chunk-gb requires --all-nodes")}
  var id string;now:=time.Now();expires:=now.Add(time.Duration(days)*24*time.Hour)
  e:=managerEdit(dir,func(l *sharedquota.Ledger)error{var e error;if createAll{chunk:=createChunk;if chunk==0{chunk=1};id,e=l.CreateAllNodes(name,gb,chunk,expires,now)}else{id,e=l.Create(name,gb,expires)};return e})
  if e==nil{fmt.Fprintln(c.OutOrStdout(),"account_id:",id)};return e
 }}
 create.Flags().BoolVar(&createAll,"all-nodes",false,"Follow current and future nodes with one shared quota");create.Flags().Int64Var(&createChunk,"chunk-gb",0,"Maximum GiB per new node grant (default 1 with --all-nodes)")
 create.Flags().StringVar(&name,"name","","Account display name");create.Flags().Int64Var(&gb,"gb",0,"Total quota GiB");create.Flags().IntVar(&days,"days",30,"Validity days");_ = create.MarkFlagRequired("name");_ = create.MarkFlagRequired("gb")
 allocate:=&cobra.Command{Use:"allocate",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  var id string;e:=managerEdit(dir,func(l *sharedquota.Ledger)error{if a:=l.Account(account);a!=nil&&a.Legacy!=nil{if dir!=managerRoot{return errors.New("installed legacy authority required")};if e:=observeLegacyAccount(c.Context(),l,config.DefaultConfigFile,account);e!=nil{return errors.New("local legacy quota observation unavailable")}};var e error;id,e=l.Allocate(account,node,gb,time.Now());return e});if e==nil{fmt.Fprintln(c.OutOrStdout(),"reserved grant_id:",id)};return e
 }}
 allocate.Flags().StringVar(&account,"account","","Account ID");allocate.Flags().StringVar(&node,"node","","Node ID");allocate.Flags().Int64Var(&gb,"gb",0,"Reserved GiB");for _,f:=range []string{"account","node","gb"}{_ = allocate.MarkFlagRequired(f)}
 release:=&cobra.Command{Use:"release",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{return managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Release(account,grant)})}}
 release.Flags().StringVar(&account,"account","","Account ID");release.Flags().StringVar(&grant,"grant","","Grant ID");_ = release.MarkFlagRequired("account");_ = release.MarkFlagRequired("grant")
 revoke:=&cobra.Command{Use:"revoke",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{return managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Revoke(account)})}}
 revoke.Flags().StringVar(&account,"account","","Account ID");_ = revoke.MarkFlagRequired("account")
 renew:=&cobra.Command{Use:"renew",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if days<1||days>3650{return errors.New("invalid days")};now:=time.Now();return managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Renew(account,gb,now.Add(time.Duration(days)*24*time.Hour),now)})
 }}
 renew.Flags().StringVar(&account,"account","","Account ID");renew.Flags().Int64Var(&gb,"gb",0,"New total quota GiB");renew.Flags().IntVar(&days,"days",30,"Validity days");_ = renew.MarkFlagRequired("account");_ = renew.MarkFlagRequired("gb")
 sync:=&cobra.Command{Use:"sync",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{return reconcile(c.Context(),dir,sshNode)}}
 var removeNode string
 remove:=&cobra.Command{Use:"remove",Short:"Retire a VPS from subscriptions; preserve reservations until signed closure",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if e:=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Retire(removeNode)});e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Node retired from subscriptions; unsettled grants retain their reservations until signed closure.")
  return nil
 }}
 remove.Flags().StringVar(&removeNode,"node","","Enrolled node ID");_ = remove.MarkFlagRequired("node")
 status:=&cobra.Command{Use:"status",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  l,_,e:=loadManager(dir);if e!=nil{return e}
  path:="";if dir==managerRoot{path=config.DefaultConfigFile}
  ctx,cancel:=context.WithTimeout(c.Context(),15*time.Second);defer cancel()
  blocked,_:=observeLegacyAccounts(ctx,l,path)
  now:=time.Now();for _,n:=range l.Nodes{state:=n.Health;if n.Retired{state="retired"}else if state==""{state="unverified"}else if state=="ready"&&!n.Ready(now){state="stale"};fmt.Fprintln(c.OutOrStdout(),"node",n.ID,state)}
  for _,a:=range l.Accounts{fmt.Fprintln(c.OutOrStdout(),a.Summary());if a.Legacy!=nil{state:="verified local observation";if !a.Legacy.Ready{state="migration pending"}else if blocked[a.ID]{state="local observation unavailable; last confirmed usage only"};fmt.Fprintln(c.OutOrStdout(),"  legacy:",state,"; local reserve",a.Legacy.LocalGB,"GiB; independent revoke/renew unavailable")};for _,g:=range a.Grants{country:="unknown";if g.Last!=nil&&g.Last.Country!=""{country=g.Last.Country};fmt.Fprintln(c.OutOrStdout()," ",g.Grant.ID,g.Grant.Node,country,g.State,g.Grant.GB,"GiB")}};return nil
 }}
 link:=&cobra.Command{Use:"link",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  l,_,e:=loadManager(dir);if e!=nil{return e};a:=l.Account(account);if a==nil{return errors.New("account not found")}
  if a.Legacy!=nil{links,e:=verifiedVPSAccountLinks(c.Context(),dir,account);if e!=nil{return e};for _,link:=range links{fmt.Fprintln(c.OutOrStdout(),link)};return nil}
  fmt.Fprintln(c.OutOrStdout(),"/sub/"+a.Token+".json");fmt.Fprintln(c.OutOrStdout(),"/sub/"+a.Token+".windows.json");return nil
 }}
 link.Flags().StringVar(&account,"account","","Account ID");_ = link.MarkFlagRequired("account")
 var listen string
 serve:=&cobra.Command{Use:"serve",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{ctx,stop:=signal.NotifyContext(c.Context(),os.Interrupt,syscall.SIGTERM);defer stop();return serveShared(ctx,dir,listen)}}
 serve.Flags().StringVar(&listen,"listen","127.0.0.1:17895","Explicit loopback listener behind authenticated TLS reverse proxy")
 var autoAccount string;var autoNodes []string;var autoChunk int64;var autoOff,autoAll bool
 auto:=&cobra.Command{Use:"auto",Short:"Opt into conservative automatic allocation of available quota",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if autoOff&&(len(autoNodes)>0||autoChunk!=0||autoAll){return errors.New("--off cannot be combined with a policy")}
  var policy *sharedquota.AutoPolicy
  if !autoOff{policy=&sharedquota.AutoPolicy{Nodes:autoNodes,ChunkGB:autoChunk,AllNodes:autoAll}}
  return managerEdit(dir,func(l *sharedquota.Ledger)error{return l.SetAuto(autoAccount,policy)})
 }}
 auto.Flags().StringVar(&autoAccount,"account","","Account ID")
 auto.Flags().StringSliceVar(&autoNodes,"nodes",nil,"Ordered enrolled node IDs")
 auto.Flags().BoolVar(&autoAll,"all-nodes",false,"Follow all current and future enrolled nodes (instead of --nodes)")
 auto.Flags().Int64Var(&autoChunk,"chunk-gb",0,"Maximum GiB per new grant")
 auto.Flags().BoolVar(&autoOff,"off",false,"Disable policy without releasing existing grants")
 _=auto.MarkFlagRequired("account")
 group.AddCommand(initManager,nodeInit,agent,enroll,ready,newReadyLocalCommand(),newPrepareNativeConfigCommand(),newPrepareEmptyPoolCommand(),newPrepareNativeEngineCommand(),newStartNativeServicesCommand(),newOnboardReadyCommand(&dir),newOnboardNativeCommand(&dir),create,allocate,release,revoke,renew,sync,status,link,serve,auto,remove,newCoordinatorServiceCommand(&dir),newSharedSubscriptionPreflightCommand(&dir),newSharedSubscriptionActivationCommand(&dir,false),newSharedSubscriptionActivationCommand(&dir,true),newLegacyMigrationPlanCommand(&dir),newLegacyMigrationCommand(&dir,false),newLegacyMigrationCommand(&dir,true),newStandbyStatusCommand(&dir),newPrimaryStandbySetupCommand(&dir),newStandbyFreezePreviewCommand(&dir),newStandbyHandoverPreviewCommand(&dir),newNodeStandbyPinPreviewCommand(),newNodeSuccessorPinPreviewCommand(),newCandidateCeremonyCommand(&dir,"init"),newCandidateCeremonyCommand(&dir,"prepare"),newCandidateCeremonyCommand(&dir,"bootstrap"))
 return group
}
func init(){rootCmd.AddCommand(sharedNodesCommand())}


// No ledger state changes; the eventual automatic enrollment must complete
// this check through the pinned SSH transport BEFORE committing a node.
func verifyNodeReadiness(ctx context.Context,n sharedquota.Node,key ed25519.PrivateKey,transport nodeTransport)error{
 if len(key)!=ed25519.PrivateKeySize||len(n.PublicKey)!=ed25519.PublicKeySize||!federation.ID(n.ID)||transport==nil{return errors.New("invalid readiness identities")}
 q:=sharedquota.ReadyRequest{Version:1,Kind:"readiness",Nonce:sharedquota.ID(),Issued:time.Now().Unix(),Controller:sharedquota.BindingID(key.Public().(ed25519.PublicKey)),Node:n.ID}
 raw,e:=sharedquota.Sign(q,key);if e!=nil{return e}
 reply,e:=transport(ctx,n,raw);if e!=nil{return errors.New("node readiness unavailable")}
 return sharedquota.VerifyReadyReport(reply,ed25519.PublicKey(n.PublicKey),q)
}


// New automatic onboarding must use this gate; never publish an unproven
// membership. Manual legacy enroll remains available for compatibility.
func enrollVerifiedNode(ctx context.Context,dir string,n sharedquota.Node,transport nodeTransport)error{
 if e:=requireNoManagerStandby(dir);e!=nil{return e}
 if e:=validSSH(n);e!=nil{return e}
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return e};defer unlock()
 l,key,e:=loadManagerForMutation(ctx,dir);if e!=nil{return e}
 if existing:=l.Node(n.ID);existing!=nil{
  if existing.Retired{return errors.New("node identity was retired")}
  if existing.Host!=n.Host||existing.Port!=n.Port||existing.SSHKey!=n.SSHKey||existing.KnownHosts!=n.KnownHosts||!bytes.Equal(existing.PublicKey,n.PublicKey){return errors.New("enrolled node identity differs")}
  return verifyNodeReadiness(ctx,n,key,transport)
 }
 if e=l.AddNode(n);e!=nil{return e} // validate in memory only
 if e=verifyNodeReadiness(ctx,n,key,transport);e!=nil{return e}
 if e=ctx.Err();e!=nil{return e}
 return saveManagerContext(ctx,dir,l)
}
