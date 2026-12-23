package cmd

import (
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/json"
 "errors"
 "reflect"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/actions"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/coreinstall"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/keys"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/msVPNco/rovunet-panel/internal/transport"
)

func TestSharedQuotaLegacyCombinedLocalRemoteHTTP(t *testing.T){
 ctx:=context.Background();now:=time.Now().UTC().Truncate(time.Second);root:=t.TempDir()
 oldSubs:=transport.SubscriptionDir;transport.SubscriptionDir=filepath.Join(root,"subs");defer func(){transport.SubscriptionDir=oldSubs}()
 oldCore:=coreinstall.Root;coreinstall.Root=filepath.Join(root,"empty-cores");defer func(){coreinstall.Root=oldCore}()
 dir:=filepath.Join(root,"manager");if e:=os.Mkdir(dir,0700);e!=nil{t.Fatal(e)}
 key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
 l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(key.Public().(ed25519.PublicKey))}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 server,store:=sharedquota.ID(),sharedquota.ID()
 dbDir:=filepath.Join(root,"quota");db,e:=quota.Create(ctx,dbDir,server,store);if e!=nil{t.Fatal(e)};defer db.Close()
 if e=db.FinishBootstrap(dbDir);e!=nil{t.Fatal(e)}
 u:=config.UserConfig{Username:"fixture",Password:"fixture-private",AccountID:sharedquota.ID(),PeriodID:sharedquota.ID(),SubToken:sharedquota.ID(),QuotaGB:5,ExpiresAt:now.Add(time.Hour).Format(time.RFC3339),SQLiteMeter:&config.SQLiteBinding{Directory:dbDir,Store:store}}
 k:=quota.Key{Account:u.AccountID,Period:u.PeriodID}
 if e=db.NewPeriod(ctx,k,u.QuotaBytes());e!=nil{t.Fatal(e)}
 if e=db.ReserveNative(ctx,k,"first","up",500);e!=nil{t.Fatal(e)}
 if e=db.Settle(ctx,k,"first",500);e!=nil{t.Fatal(e)}
 secret:=filepath.Join(root,"vless.secret");if e=keys.GenerateVLESSSecret(secret);e!=nil{t.Fatal(e)}
 cfg:=config.Default();cfg.ServerID=server;cfg.PublicAddress="203.0.113.7";cfg.Users=[]config.UserConfig{u}
 cfg.SharedSubscriptionFront="naive"
 cfg.Tunnels=[]config.TunnelConfig{
  {Tag:"naive",Enabled:true,Transport:config.TransportNaive,Backend:config.BackendSOCKS,Domain:"fixture.example.com",Naive:&config.NaiveConfig{Port:443}},
  {Tag:"native",Enabled:true,Transport:config.TransportVLESS,Backend:config.BackendDirect,Domain:"fixture.example.com",VLESS:&config.VLESSConfig{Port:2053,Path:"/native",Front:"naive",SecretFile:secret}},
 }
 cfg.EnsureAddressIdentities()
 path:=filepath.Join(root,"config.json");if e=cfg.SaveTo(path);e!=nil{t.Fatal(e)}
 if e=handlers.WriteSubscriptions(cfg,&actions.StdOutput{});e!=nil{t.Fatal(e)}
 url:=handlers.SubscriptionURL(cfg,u)
 oldFeeds:=map[string]federation.Feed{}
 for _,platform:=range []string{"android","windows"}{
  f,e:=handlers.LegacySharedLocalFeed(cfg,u,platform);if e!=nil||len(f.Items)==0{t.Fatal("existing local render unavailable",e)}
  oldFeeds[platform]=f
 }
 op:=sharedquota.ID();j,e:=prepareLegacyCutover(ctx,dir,path,u.AccountID,op,2,now);if e!=nil{t.Fatal(e)}
 originalStatus:=sharedquota.Status{Version:1,Server:server,Account:u.AccountID,Period:u.PeriodID,State:"active",Expires:u.ExpiresAt,Limit:5*sharedquota.GiB,Used:500,Meter:"partial",Generated:now.Format(time.RFC3339),Revision:81}
 raw,e:=json.Marshal(originalStatus);if e!=nil{t.Fatal(e)}
 prior,e:=legacyStatusRevision(raw,j.Stage);if e!=nil||prior!=81{t.Fatal("old status floor incorrect",e)}
 bad:=originalStatus;bad.Used=501;raw,_=json.Marshal(bad)
 if _,e=legacyStatusRevision(raw,j.Stage);e==nil{t.Fatal("regressed local baseline accepted")}
 h:=subscriptionHandlerWithLegacy(dir,path)
 request:=func(suffix string)*httptest.ResponseRecorder{w:=httptest.NewRecorder();h.ServeHTTP(w,httptest.NewRequest("GET","/sub/"+u.SubToken+suffix,nil));return w}
 if w:=request(".json");w.Code!=404{t.Fatal("staged token exposed",w.Code)}
 if _,e=applyStagedLegacyPartition(ctx,dir,path,u.AccountID,op,now);e!=nil{t.Fatal(e)}
 partitioned,e:=config.LoadFrom(path);if e!=nil{t.Fatal(e)}
 published,e:=config.LegacyAuthorityDigest(partitioned,u.AccountID,op);if e!=nil{t.Fatal(e)}
 l,_,e=loadManager(dir);if e!=nil{t.Fatal(e)}
 // Real old static renderer, journal, atomic exchange, SQLite and HTTP
 // resolver. The process/TLS preflight is injected in this unit fixture;
 // actual installed systemd/Caddy proof is a separate integration test.
 fail:=errors.New("fixture proof interruption")
 checks,proofs:=0,0
 runtime:=legacyPublicationRuntime{
  check:func(context.Context,*config.Config,*legacyCutoverJournal)error{checks++;return nil},
  prove:func(_ context.Context,_ *config.Config,j *legacyCutoverJournal)error{
   proofs++
   if !config.LegacyPartitionPending(path){t.Fatal("hold cleared before probe")}
   persisted,_,e:=loadManager(dir);if e!=nil{t.Fatal(e)}
   a:=persisted.Account(u.AccountID)
   if a.Legacy.Ready||a.AvailableGB()!=0||len(a.Grants)!=0{t.Fatal("preview opened durable remote credit")}
   if j.Publication==nil||j.Publication.BindingSHA!=published{t.Fatal("missing durable exact publication")}
   for _,platform:=range []string{"android","windows"}{
    suffix:=".json";statusSuffix:=".status.json";if platform=="windows"{suffix=".windows.json";statusSuffix=".windows.status.json"}
    w:=request(suffix);if w.Code!=200{t.Fatal("preview unavailable",w.Code)}
    f,e:=federation.DecodeFeed(w.Body.Bytes());if e!=nil||!reflect.DeepEqual(f,oldFeeds[platform]){t.Fatal("preview does not preserve old items",e)}
    w=request(statusSuffix);var st sharedquota.Status
    if w.Code!=200||sharedquota.Strict(w.Body.Bytes(),&st)!=nil||st.Account!=u.AccountID||st.Period!=u.PeriodID||st.Used!=500||st.Limit!=5*sharedquota.GiB||st.Revision<=j.Publication.PriorRevision{t.Fatal("preview status differs",w.Code)}
   }
   if proofs==1{return fail}
   return nil
  },
 }
 // A failed post-retirement probe leaves a recoverable full hold.
 if e=finishStagedLegacyCutover(ctx,dir,path,u.AccountID,op,runtime,now);!errors.Is(e,fail){t.Fatal("expected runtime proof interruption",e)}
 if !config.LegacyPartitionPending(path){t.Fatal("failed proof opened local fence")}
 saved,_,e:=loadManager(dir);if e!=nil||saved.Account(u.AccountID).AvailableGB()!=0{t.Fatal("failed proof released escrow",e)}
 pending,e:=readLegacyCutover(dir);if e!=nil||pending==nil||pending.Publication==nil||pending.Publication.Proven{t.Fatal("failed proof unexpectedly committed",e)}
 prior=pending.Publication.PriorRevision
 if e=finishStagedLegacyCutover(ctx,dir,path,u.AccountID,sharedquota.ID(),runtime,now);e==nil{t.Fatal("foreign operation accepted")}
 if e=finishStagedLegacyCutover(ctx,dir,path,u.AccountID,op,runtime,now);e!=nil{t.Fatal("exact forward recovery failed",e)}
 if checks<3||proofs!=2||config.LegacyPartitionPending(path){t.Fatal("proof or hold completion differs")}
 if pending,e=readLegacyCutover(dir);e!=nil||pending!=nil{t.Fatal("completed journal retained",e)}
 lease,e:=config.AdmitFinite(path,u.Username);if e!=nil{t.Fatal("strict local admission not reopened",e)};lease.Close()
 l,_,e=loadManager(dir);if e!=nil||!l.Account(u.AccountID).Legacy.Ready||l.Account(u.AccountID).AvailableGB()!=3{t.Fatal("completed credit differs",e)}
 node:=sharedquota.ID();pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 if e=l.AddNode(sharedquota.Node{ID:node,Host:"node.invalid",Port:22,SSHKey:"key",KnownHosts:"pin",PublicKey:pub});e!=nil{t.Fatal(e)}
 if e=l.RecordHealth(node,true,now);e!=nil{t.Fatal(e)}
 grant,e:=l.Allocate(u.AccountID,node,1,now);if e!=nil{t.Fatal(e)}
 q,e:=l.Request(u.AccountID,grant,now);if e!=nil{t.Fatal(e)}
 remote:=federation.Feed{Version:1,Name:"fixture",Items:[]federation.Item{{ID:"remote",Link:"vless://synthetic@node.invalid:443#DE"}}}
 report:=sharedquota.Report{Version:1,Nonce:q.Nonce,Grant:q.Grant,Phase:"active",Confirmed:123,Country:"DE",Android:&remote,Windows:&remote}
 signed,e:=sharedquota.Sign(report,priv);if e!=nil{t.Fatal(e)}
 var checked sharedquota.Report;if e=sharedquota.Verify(signed,pub,&checked);e!=nil{t.Fatal(e)}
 if e=l.Apply(q,checked,now);e!=nil{t.Fatal(e)}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 assertFeeds:=func(remoteVisible,localVisible bool){
  t.Helper()
  for _,platform:=range []string{"android","windows"}{
   suffix:=".json";if platform=="windows"{suffix=".windows.json"}
   w:=request(suffix);if w.Code!=200||w.Header().Get("Cache-Control")!="no-store"{t.Fatal("combined feed unavailable",w.Code)}
   f,e:=federation.DecodeFeed(w.Body.Bytes());if e!=nil||f.Items==nil||f.Name!=u.Username{t.Fatal("combined feed contract",e)}
   want:=0;if localVisible{want+=len(oldFeeds[platform].Items)};if remoteVisible{want++}
   if len(f.Items)!=want{t.Fatal("incorrect path count",len(f.Items),want)}
   if localVisible{for i,item:=range oldFeeds[platform].Items{if f.Items[i]!=item{t.Fatal("existing local link/ID changed")}}}
   if remoteVisible&&!strings.HasSuffix(f.Items[len(f.Items)-1].Link,"#DE"){t.Fatal("remote missing")}
  }
 }
 readStatus:=func(suffix string)sharedquota.Status{
  t.Helper();w:=request(suffix);if w.Code!=200{t.Fatal("combined status unavailable",w.Code)}
  var s sharedquota.Status;if sharedquota.Strict(w.Body.Bytes(),&s)!=nil||s.Account!=u.AccountID||s.Period!=u.PeriodID||s.Server!=server||s.Expires!=u.ExpiresAt||s.Limit!=5*sharedquota.GiB||s.Revision<=prior{t.Fatal("combined status identity/limit changed")}
  return s
 }
 assertFeeds(true,true)
 first:=readStatus(".status.json");if first.Used!=623{t.Fatal("combined usage differs",first.Used)}
 if e=db.ReserveNative(ctx,k,"additional","down",20);e!=nil{t.Fatal(e)}
 if e=db.Settle(ctx,k,"additional",20);e!=nil{t.Fatal(e)}
 second:=readStatus(".windows.status.json");if second.Used!=643||second.Revision<=first.Revision{t.Fatal("live local usage or revision regressed")}
 if e=l.RecordHealth(node,false,now);e!=nil{t.Fatal(e)}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 assertFeeds(false,true)
 if e=l.Retire(node);e!=nil{t.Fatal(e)}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 assertFeeds(false,true)
 if l.Account(u.AccountID).ReservedGB()!=3{t.Fatal("unconfirmed remote escrow released")}
 if e=db.ReserveNative(ctx,k,"finish-local","up",2*sharedquota.GiB-520);e!=nil{t.Fatal(e)}
 if e=db.Settle(ctx,k,"finish-local",2*sharedquota.GiB-520);e!=nil{t.Fatal(e)}
 assertFeeds(false,false)
 if s:=readStatus(".status.json");s.Used!=2*sharedquota.GiB+123||s.State!="active"{t.Fatal("local cap incorrectly exhausted global account")}
 updated,e:=config.LoadFrom(path);if e!=nil{t.Fatal(e)}
 if updated.Users[0].Password!=u.Password||handlers.SubscriptionURL(updated,updated.Users[0])!=url{t.Fatal("existing URL or credential changed")}
 updated.Users=append(updated.Users,config.UserConfig{Username:"another",Password:"fixture-other",AccountID:sharedquota.ID(),PeriodID:sharedquota.ID(),SubToken:sharedquota.ID()})
 if e=updated.Save();e!=nil{t.Fatal(e)}
 assertFeeds(false,false)
 updated.Users[0].Password="foreign"
 if e=updated.Save();e==nil{t.Fatal("independent credential change accepted")}
 raw,e=json.Marshal(updated);if e!=nil{t.Fatal(e)}
 if e=os.WriteFile(path,raw,0600);e!=nil{t.Fatal(e)}
 if w:=request(".json");w.Code!=503{t.Fatal("foreign authority allowed",w.Code)}
}
