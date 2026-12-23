package cmd

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "net/http/httptest"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)
func TestSharedQuotaLegacyCutoverJournal(t *testing.T){
 ctx:=context.Background();now:=time.Now().Truncate(time.Second);root:=t.TempDir()
 dir:=filepath.Join(root,"manager");if e:=os.Mkdir(dir,0700);e!=nil{t.Fatal(e)}
 key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
 empty:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(key.Public().(ed25519.PublicKey))}
 if e=saveManager(dir,empty);e!=nil{t.Fatal(e)}
 server,store:=sharedquota.ID(),sharedquota.ID()
 dbDir:=filepath.Join(root,"quota");db,e:=quota.Create(ctx,dbDir,server,store);if e!=nil{t.Fatal(e)};defer db.Close()
 if e=db.FinishBootstrap(dbDir);e!=nil{t.Fatal(e)}
 u:=config.UserConfig{Username:"fixture",Password:"fixture-private-password",AccountID:sharedquota.ID(),PeriodID:sharedquota.ID(),SubToken:sharedquota.ID(),QuotaGB:5,ExpiresAt:now.Add(time.Hour).Format(time.RFC3339),SQLiteMeter:&config.SQLiteBinding{Directory:dbDir,Store:store}}
 k:=quota.Key{Account:u.AccountID,Period:u.PeriodID}
 if e=db.NewPeriod(ctx,k,u.QuotaBytes());e!=nil{t.Fatal(e)}
 if e=db.ReserveNative(ctx,k,"first","up",500);e!=nil{t.Fatal(e)}
 if e=db.Settle(ctx,k,"first",500);e!=nil{t.Fatal(e)}
 cfg:=config.Default();cfg.ServerID=server;cfg.Users=[]config.UserConfig{u};cfg.Tunnels=[]config.TunnelConfig{{Tag:"native",Enabled:true,Transport:config.TransportVLESS,VLESS:&config.VLESSConfig{}}}
 path:=filepath.Join(root,"config.json");if e=cfg.SaveTo(path);e!=nil{t.Fatal(e)}
 original,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 op:=sharedquota.ID()
 j,e:=prepareLegacyCutover(ctx,dir,path,u.AccountID,op,2,now);if e!=nil{t.Fatal(e)}
 raw,e:=privateRead(filepath.Join(dir,legacyCutoverFilename),64<<10);if e!=nil||bytes.Contains(raw,[]byte(u.Password)){t.Fatal("journal unsafe or contains password",e)}
 if j.Stage.Account!=u.AccountID||j.Stage.Token!=u.SubToken||j.Stage.Period!=u.PeriodID||j.Baseline.Confirmed!=500{t.Fatal("staged old identity differs")}
 if _,e=prepareLegacyCutover(ctx,dir,path,u.AccountID,sharedquota.ID(),2,now);e==nil{t.Fatal("competing journal accepted")}
 if _,e=prepareLegacyCutover(ctx,dir,path,u.AccountID,op,3,now);e==nil{t.Fatal("changed split accepted")}
 // Simulate process death after journal publication, before ledger publication.
 if e=saveManager(dir,empty);e!=nil{t.Fatal(e)}
 if retry,e:=prepareLegacyCutover(ctx,dir,path,u.AccountID,op,2,now);e!=nil||retry!=j{t.Fatal("interrupted stage not recovered",e)}
 saved,_,e:=loadManager(dir);if e!=nil{t.Fatal(e)}
 a:=saved.Account(u.AccountID);if a==nil||a.AvailableGB()!=0||a.ReservedGB()!=5||a.Legacy.Partitioned{t.Fatal("stage released budget")}
 if _,e=prepareLegacyCutover(ctx,dir,path,u.AccountID,op,2,now);e!=nil{t.Fatal("repeat stage failed",e)}
 if current,e:=os.ReadFile(path);e!=nil||!bytes.Equal(current,original){t.Fatal("stage changed existing config",e)}
 if lim,e:=db.Limit(ctx,k);e!=nil||lim!=u.QuotaBytes(){t.Fatal("stage changed local cap",e)}
 // Even a missing old config must not permit the staged token to be
 // served by the generic coordinator handler.
 for _,suffix:=range []string{".json",".windows.json",".status.json",".windows.status.json"}{
  w:=httptest.NewRecorder();subscriptionHandler(dir).ServeHTTP(w,httptest.NewRequest("GET","/sub/"+u.SubToken+suffix,nil));if w.Code!=404{t.Fatal("staged remote fallback exposed",w.Code)}
 }
 // Exercise the real SQLite primitive in this fixture only. It still cannot
 // open any remote grant until the subsequent config/runtime cutover.
 b,e:=db.PartitionLegacyNative(ctx,k,op,j.Baseline,2*sharedquota.GiB,j.Stage.Expires);if e!=nil{t.Fatal(e)}
 proof:=sharedquota.LocalPartitionProof{Account:k.Account,Period:k.Period,Server:b.Server,Store:b.Store,Operation:op,Limit:b.Limit,Confirmed:b.Confirmed,Pending:b.Pending,Sequence:b.Sequence,Expires:b.Expires}
 if e=saved.RecordLegacyPartition(proof);e!=nil{t.Fatal(e)}
 if e=saveManager(dir,saved);e!=nil{t.Fatal(e)}
 saved,_,e=loadManager(dir);if e!=nil||saved.Account(u.AccountID).AvailableGB()!=0||saved.Account(u.AccountID).ReservedGB()!=5{t.Fatal("DB cap proof prematurely released remote escrow",e)}
 if e=os.WriteFile(path,append(original,'\n'),0600);e!=nil{t.Fatal(e)}
 if _,e=prepareLegacyCutover(ctx,dir,path,u.AccountID,op,2,now);e==nil{t.Fatal("changed config accepted")}
}
