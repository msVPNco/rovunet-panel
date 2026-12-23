package handlers

import (
 "bytes"
 "errors"
 "os"
 "path/filepath"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/transport"
)

func TestSharedQuotaLegacyStaticAuthority(t *testing.T){
 oldDir:=transport.SubscriptionDir;transport.SubscriptionDir=filepath.Join(t.TempDir(),"subs");defer func(){transport.SubscriptionDir=oldDir}()
 cfg:=subTestConfig()
 cfg.SharedSubscriptionFront="naive"
 cfg.Users[0].QuotaGB=5
 cfg.Users[0].SQLiteMeter=&config.SQLiteBinding{Directory:"/fixture/private",Store:config.NewID()}
 u:=cfg.Users[0]
 p:=filepath.Join(t.TempDir(),"config.json");if e:=cfg.SaveTo(p);e!=nil{t.Fatal(e)}
 // This isolates the real publication filesystem; the database partition
 // and local/remote receipt are independently covered by the SQLite fixture.
 if e:=os.MkdirAll(publicDir(),0711);e!=nil{t.Fatal(e)}
 var hashes [4]string
 for i,s:=range aliasSuffixes[:4]{
  raw:=[]byte("existing"+s);hashes[i]=digest(raw)
  if e:=os.WriteFile(filepath.Join(publicDir(),u.SubToken+s),raw,0644);e!=nil{t.Fatal(e)}
 }
 trust:=filepath.Join(publicDir(),u.SubToken+trustSuffix)
 if e:=os.WriteFile(trust,[]byte("existing-trust"),0644);e!=nil{t.Fatal(e)}
 other:=filepath.Join(publicDir(),cfg.Users[1].SubToken+".json")
 if e:=os.WriteFile(other,[]byte("other"),0644);e!=nil{t.Fatal(e)}
 raw,e:=os.ReadFile(p);if e!=nil{t.Fatal(e)}
 op:=config.NewID();s:=config.LegacyPartitionSpec{Account:u.AccountID,Period:u.PeriodID,User:u.Username,Server:cfg.ServerID,Store:u.SQLiteMeter.Store,Operation:op,BeforeSHA:digest(raw),TotalGB:5,LocalGB:2}
 if e=RetireLegacyStaticResources(cfg,u.AccountID,op,hashes);e==nil{t.Fatal("unheld retirement accepted")}
 ok:=func()error{return nil}
 if _,e=config.ApplyLegacyPartition(p,s,ok,ok);e!=nil{t.Fatal(e)}
 cfg,e=config.LoadFrom(p);if e!=nil{t.Fatal(e)}
 if e=WriteSubscriptions(cfg,discardOutput{});!errors.Is(e,config.ErrLegacyPartitionPending){t.Fatal("ordinary publication entered during hold",e)}
 bad:=hashes;bad[1]=digest([]byte("other"))
 if e=RetireLegacyStaticResources(cfg,u.AccountID,op,bad);e==nil{t.Fatal("changed resource accepted")}
 for _,s:=range aliasSuffixes[:4]{if _,e=os.Stat(filepath.Join(publicDir(),u.SubToken+s));e!=nil{t.Fatal("partial retirement",e)}}
 for i:=0;i<2;i++{if e=RetireLegacyStaticResources(cfg,u.AccountID,op,hashes);e!=nil{t.Fatal(e)}}
 for _,s:=range aliasSuffixes[:4]{if _,e=os.Stat(filepath.Join(publicDir(),u.SubToken+s));!os.IsNotExist(e){t.Fatal("old static resource retained",e)}}
 if b,e:=os.ReadFile(other);e!=nil||!bytes.Equal(b,[]byte("other")){t.Fatal("unrelated resource changed",e)}
 if b,e:=os.ReadFile(trust);e!=nil||!bytes.Equal(b,[]byte("existing-trust")){t.Fatal("trust changed",e)}
 // TEST ONLY: the final orchestrator will remove this hold after proofs.
 if e=os.Remove(p+".legacy-partition.pending");e!=nil{t.Fatal(e)}
 if e=WriteSubscriptions(cfg,discardOutput{});e!=nil{t.Fatal(e)}
 for _,s:=range aliasSuffixes[:4]{if _,e=os.Stat(filepath.Join(publicDir(),u.SubToken+s));!os.IsNotExist(e){t.Fatal("static fallback regenerated",e)}}
 if b,e:=os.ReadFile(trust);e!=nil||!bytes.Equal(b,[]byte("existing-trust")){t.Fatal("trust changed on refresh",e)}
 if _,e=os.Stat(other);e!=nil{t.Fatal("normal subscription missing",e)}
}
