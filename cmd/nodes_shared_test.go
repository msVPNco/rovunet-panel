package cmd

import (
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "errors"
 "net"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "sync/atomic"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)
type testMeter struct {store *quota.Store; country string}
func (m testMeter) Provision(r sharedquota.NodeRecord)error{return m.store.NewFederatedPeriod(context.Background(),quota.Key{Account:r.LocalAccount(),Period:r.LocalPeriod()},r.Grant.GB*sharedquota.GiB,r.Grant.Expires)}
func (m testMeter) Inspect(r sharedquota.NodeRecord)(sharedquota.Report,error){
 a,e:=m.store.Metadata(context.Background(),quota.Key{Account:r.LocalAccount(),Period:r.LocalPeriod()})
 f:=federation.Feed{Version:1,Name:"test",Items:[]federation.Item{{ID:"vless",Link:"vless://synthetic@node.invalid:443#"+m.country}}}
 return sharedquota.Report{Confirmed:a.Confirmed,Pending:a.Pending,Country:m.country,Android:&f,Windows:&f},e
}
func (m testMeter) Close(r sharedquota.NodeRecord)(sharedquota.Report,error){
 k:=quota.Key{Account:r.LocalAccount(),Period:r.LocalPeriod()}
 if e:=m.store.CloseFederatedPeriod(context.Background(),k,"close:"+r.Grant.ID,r.Grant.GB*sharedquota.GiB,r.Grant.Expires);e!=nil{return sharedquota.Report{},e}
 a,e:=m.store.Metadata(context.Background(),k)
 return sharedquota.Report{Confirmed:a.Confirmed,Pending:a.Pending,Country:m.country},e
}
func TestSharedQuotaCoordinatorTwoDurableNodes(t *testing.T){
 ctx:=context.Background();root:=t.TempDir();dir:=filepath.Join(root,"manager")
 if e:=os.Mkdir(dir,0700);e!=nil{t.Fatal(e)}
 key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
 l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(key.Public().(ed25519.PublicKey))}
 type worker struct{key ed25519.PrivateKey;j fileJournal;m testMeter}
 nodes:=map[string]worker{};ids:=[]string{strings.Repeat("a",32),strings.Repeat("b",32)}
 for i,id:=range ids{
  pub,k,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
  journal:=filepath.Join(root,id);if e=os.Mkdir(journal,0700);e!=nil{t.Fatal(e)}
  db:=filepath.Join(journal,"db")
  s,e:=quota.Create(ctx,db,id,"store");if e!=nil{t.Fatal(e)}
  if e=s.FinishBootstrap(db);e!=nil{t.Fatal(e)};defer s.Close()
  country:=[]string{"DE","PL"}[i]
  nodes[id]=worker{k,fileJournal{journal},testMeter{s,country}}
  if e=l.AddNode(sharedquota.Node{ID:id,Host:"node.invalid",Port:22,SSHKey:"/root/fixture",KnownHosts:"/root/known",PublicKey:pub});e!=nil{t.Fatal(e)}
 }
 now:=time.Now();account,e:=l.Create("shared",50,now.Add(time.Hour));if e!=nil{t.Fatal(e)}
 g1,e:=l.Allocate(account,ids[0],20,now);if e!=nil{t.Fatal(e)}
 g2,e:=l.Allocate(account,ids[1],30,now);if e!=nil{t.Fatal(e)}
 if _,e=l.Allocate(account,ids[0],1,now);e==nil{t.Fatal("overallocated")}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 dropClose:=false
 unready,invalidReceipt:="",""
 var beforeInspect func()
 transport:=func(_ context.Context,n sharedquota.Node,b []byte)([]byte,error){
  w:=nodes[n.ID];pub:=key.Public().(ed25519.PublicKey)
  if q,e:=sharedquota.VerifyReadyRequest(b,pub,n.ID,time.Now());e==nil{
   return sharedquota.ReadyReply(q,w.key,func()error{if n.ID==unready{return errors.New("fixture service unavailable")};return nil})
  }
  q,e:=sharedquota.VerifyRequest(b,pub,n.ID,time.Now());if e!=nil{return nil,e}
  if n.ID==ids[0]&&q.Action=="inspect"&&beforeInspect!=nil{beforeInspect()}
  r,e:=sharedquota.Execute(w.j,w.m,q,time.Now());if e!=nil{return nil,e}
  if q.Action=="close"&&dropClose{return nil,errors.New("lost acknowledgement")}
  if n.ID==invalidReceipt&&q.Action=="inspect"{return []byte("invalid signed receipt"),nil}
  return sharedquota.Sign(r,w.key)
 }
 if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)}
 l,_,e=loadManager(dir);if e!=nil{t.Fatal(e)}
 a:=l.Account(account);if a.AvailableGB()!=0{t.Fatal("duplicated budget")}
 token:=a.Token
 for i,g:=range []string{g1,g2}{
  w:=nodes[ids[i]];r,e:=w.j.Load(g);if e!=nil{t.Fatal(e)}
  k:=quota.Key{Account:r.LocalAccount(),Period:r.LocalPeriod()}
  used:=int64(7+i)*sharedquota.GiB
  if e=w.m.store.ReserveNative(ctx,k,"used","up",used);e!=nil{t.Fatal(e)}
  if e=w.m.store.Settle(ctx,k,"used",used);e!=nil{t.Fatal(e)}
  if e=w.m.store.ReserveNative(ctx,k,"pending","down",sharedquota.GiB);e!=nil{t.Fatal(e)}
  if e=w.m.store.ReserveNative(ctx,k,"overspend","down",r.Grant.GB*sharedquota.GiB-used);e==nil{t.Fatal("node exceeded its escrow")}
 }
 if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)}
 l,_,_=loadManager(dir);a=l.Account(account)
 if a.Confirmed()!=15*sharedquota.GiB||a.Pending()!=2*sharedquota.GiB{t.Fatal("wrong pooled usage")}
 h:=subscriptionHandler(dir)
 w:=httptest.NewRecorder();h.ServeHTTP(w,httptest.NewRequest("GET","/sub/"+token+".windows.json",nil))
 if w.Code!=200{t.Fatalf("feed status %d",w.Code)}
 feed,e:=federation.DecodeFeed(w.Body.Bytes());if e!=nil||len(feed.Items)!=2||feed.Items[0].ID==feed.Items[1].ID{t.Fatal("combined feed wrong")}
 w=httptest.NewRecorder();h.ServeHTTP(w,httptest.NewRequest("GET","/sub/"+token+".windows.status.json",nil))
 if w.Code!=200||!strings.Contains(w.Body.String(),`"limit_bytes":53687091200`){t.Fatal("combined status incorrect")}
 checkPaths:=func(wantDE,wantPL bool){
  t.Helper()
  for _,suffix:=range []string{".json",".windows.json"}{
   w:=httptest.NewRecorder();h.ServeHTTP(w,httptest.NewRequest("GET","/sub/"+token+suffix,nil))
   if w.Code!=200{t.Fatalf("expected valid replacement feed, got %d",w.Code)}
   f,e:=federation.DecodeFeed(w.Body.Bytes());if e!=nil{t.Fatal(e)}
   de,pl:=false,false;for _,p:=range f.Items{de=de||strings.HasSuffix(p.Link,"#DE");pl=pl||strings.HasSuffix(p.Link,"#PL")}
   if de!=wantDE||pl!=wantPL{t.Fatal("unexpected node visibility")}
  }
 }
 checkEscrow:=func(){
  t.Helper();saved,_,e:=loadManager(dir);if e!=nil{t.Fatal(e)}
  a:=saved.Account(account);if a.Token!=token||a.AvailableGB()!=0||a.Confirmed()!=15*sharedquota.GiB||a.Pending()!=2*sharedquota.GiB{t.Fatal("health failure changed identity, escrow or usage")}
 }
 unready=ids[0]
 if e=reconcile(ctx,dir,transport);e==nil{t.Fatal("failed readiness reported success")}
 checkPaths(false,true);checkEscrow()
 unready=""
 beforeInspect=func(){checkPaths(false,true)} // new readiness alone is not a new grant receipt
 if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)};beforeInspect=nil
 checkPaths(true,true);checkEscrow()
 invalidReceipt=ids[0]
 if e=reconcile(ctx,dir,transport);e==nil{t.Fatal("invalid signature reported success")}
 checkPaths(false,true);checkEscrow()
 invalidReceipt=""
 if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)}
 checkPaths(true,true);checkEscrow()
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Release(account,g1)});e!=nil{t.Fatal(e)}
 dropClose=true
 if e=reconcile(ctx,dir,transport);e==nil{t.Fatal("lost response reported success")}
 l,_,_=loadManager(dir);if l.Account(account).AvailableGB()!=0{t.Fatal("released without proof")}
 r,_:=nodes[ids[0]].j.Load(g1)
 k:=quota.Key{Account:r.LocalAccount(),Period:r.LocalPeriod()}
 if e=nodes[ids[0]].m.store.ReserveNative(ctx,k,"after-close","up",1);e==nil{t.Fatal("closed node still admitted")}
 dropClose=false
 if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)}
 l,_,_=loadManager(dir);a=l.Account(account);if a.AvailableGB()!=12{t.Fatalf("incorrect reclaimed credit %d",a.AvailableGB())}
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{_,e:=l.Allocate(account,ids[0],12,time.Now());return e});e!=nil{t.Fatal(e)}
 if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)}
 // Removal is immediate and idempotent even without a remote reply.
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Retire(ids[0])});e!=nil{t.Fatal(e)}
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Retire(ids[0])});e!=nil{t.Fatal(e)}
 checkPaths(false,true)
 dropClose=true
 if e=reconcile(ctx,dir,transport);e==nil{t.Fatal("retired node lost acknowledgement reported success")}
 l,_,_=loadManager(dir);if !l.Node(ids[0]).Retired||l.Account(account).AvailableGB()!=0{t.Fatal("retirement erased outstanding reservation")}
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{_,e:=l.Allocate(account,ids[0],1,time.Now());return e});e==nil{t.Fatal("retired node accepted allocation")}
 dropClose=false
 if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)}
 l,_,_=loadManager(dir);if l.Account(account).AvailableGB()!=12{t.Fatal("retired node valid final receipt not applied")}
 checkPaths(false,true)
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Retire(ids[1])});e!=nil{t.Fatal(e)}
 checkPaths(false,false) // a valid empty feed, not 404, clears all old paths
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Revoke(account)});e!=nil{t.Fatal(e)}
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Renew(account,50,time.Now().Add(time.Hour),time.Now())});e==nil{t.Fatal("renewed before old leases closed")}
 w=httptest.NewRecorder();h.ServeHTTP(w,httptest.NewRequest("GET","/sub/"+token+".json",nil));if w.Code!=404{t.Fatal("revoked feed still available")}
 if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)}
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Renew(account,50,time.Now().Add(time.Hour),time.Now())});e!=nil{t.Fatal(e)}
 l,_,_=loadManager(dir);a=l.Account(account)
 if a.Token!=token||a.AvailableGB()!=50||a.Confirmed()!=0||len(a.History)!=1{t.Fatal("renewal lost identity or quota history")}
}

func TestSharedQuotaOccupiedListenerDoesNotSync(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"manager")
 if e:=os.Mkdir(dir,0700);e!=nil{t.Fatal(e)}
 key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
 l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(key.Public().(ed25519.PublicKey))}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 listener,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer listener.Close()
 var calls atomic.Int32
 ctx,cancel:=context.WithTimeout(context.Background(),time.Second);defer cancel()
 e=serveSharedUsing(ctx,dir,listener.Addr().String(),time.Millisecond,func(context.Context)error{calls.Add(1);return nil},func(string){})
 if e==nil||calls.Load()!=0{t.Fatal("failed listener attempted remote synchronization")}
}
func TestSharedQuotaSyncReportsFailureRecoveryAndRedacts(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),time.Second);defer cancel()
 msgs:=make(chan string,4);done:=make(chan struct{})
 calls:=0
 go func(){
  defer close(done)
  runSharedSync(ctx,time.Millisecond,func(context.Context)error{
   calls++;if calls<=2{return errors.New("synthetic private token")};return nil
  },func(message string){msgs<-message})
 }()
 first,second:="",""
 select{case first=<-msgs:case <-ctx.Done():t.Fatal("missing failure notice")}
 select{case second=<-msgs:case <-ctx.Done():t.Fatal("missing recovery notice")}
 cancel();<-done
 if !strings.Contains(first,"reservations retained")||!strings.Contains(second,"recovered")||strings.Contains(first+second,"synthetic private token")||len(msgs)!=0{t.Fatal("incorrect or unsafe synchronization report")}
}
func TestSharedQuotaLockCancellation(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"manager")
 unlock,e:=lockDirectory(dir);if e!=nil{t.Fatal(e)};defer unlock()
 ctx,cancel:=context.WithTimeout(context.Background(),100*time.Millisecond);defer cancel()
 second,e:=lockDirectoryContext(ctx,dir)
 if second!=nil{second();t.Fatal("competing lock acquired")}
 if !errors.Is(e,context.DeadlineExceeded){t.Fatalf("expected cancelled lock: %v",e)}
}
