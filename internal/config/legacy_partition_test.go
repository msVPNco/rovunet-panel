package config

import (
 "bytes"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "testing"
)
func TestSharedQuotaLegacyPartitionForwardFence(t *testing.T){
 path:=filepath.Join(t.TempDir(),"config.json")
 cfg:=Default();cfg.ServerID=NewID()
 user:=UserConfig{Username:"fixture",Password:"fixture-private",AccountID:NewID(),PeriodID:NewID(),SubToken:NewID(),QuotaGB:8,SQLiteMeter:&SQLiteBinding{Directory:"/fixture/private",Store:NewID()}}
 cfg.Users=[]UserConfig{user}
 if e:=cfg.SaveTo(path);e!=nil{t.Fatal(e)}
 old,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 // Preserve unknown top-level and per-user properties by inserting them
 // using the same raw JSON representation the legacy config can contain.
 fields,e:=legacyObject(old);if e!=nil{t.Fatal(e)}
 var users []json.RawMessage;if e=json.Unmarshal(fields["users"],&users);e!=nil{t.Fatal(e)}
 u,e:=legacyObject(users[0]);if e!=nil{t.Fatal(e)}
 u["future_user_property"]=json.RawMessage(`{"key":17}`)
 users[0],_=json.Marshal(u);fields["users"],_=json.Marshal(users)
 fields["future_property"]=json.RawMessage(`["preserve",42]`)
 old,_=json.Marshal(fields);if e=os.WriteFile(path,old,0600);e!=nil{t.Fatal(e)}
 spec:=LegacyPartitionSpec{Account:user.AccountID,Period:user.PeriodID,User:user.Username,Server:cfg.ServerID,Store:user.SQLiteMeter.Store,Operation:NewID(),BeforeSHA:legacyDigest(old),TotalGB:8,LocalGB:3}
 fail:=errors.New("fixture interruption")
 // Failed baseline precheck is nonmutating and leaves no pending hold.
 if _,e=ApplyLegacyPartition(path,spec,func()error{return fail},func()error{t.Fatal("commit entered after failed precheck");return nil});!errors.Is(e,fail)||LegacyPartitionPending(path){t.Fatal("baseline failure changed state",e)}
 calls:=0
 ok:=func()error{return nil}
 if _,e=ApplyLegacyPartition(path,spec,ok,func()error{calls++;return fail});!errors.Is(e,fail)||calls!=1||!LegacyPartitionPending(path){t.Fatal("interruption not held",e)}
 if raw,e:=os.ReadFile(path);e!=nil||!bytes.Equal(raw,old){t.Fatal("failed commit overwrote old config",e)}
 if lease,e:=AdmitFinite(path,user.Username);e==nil{lease.Close();t.Fatal("held user admitted")}
 if lease,e:=AdmitFinite(path,"other");e!=nil{t.Fatal("other user unnecessarily held",e)}else{lease.Close()}
 changed:=spec;changed.LocalGB=4
 if _,e=ApplyLegacyPartition(path,changed,ok,func()error{t.Fatal("changed partition committed");return nil});e==nil{t.Fatal("changed split accepted")}
 digest,e:=ApplyLegacyPartition(path,spec,ok,func()error{calls++;return nil});if e!=nil||calls!=2||digest==""{t.Fatal("forward recovery failed",e)}
 next,e:=os.ReadFile(path);if e!=nil||legacyDigest(next)!=digest{t.Fatal("new bytes not committed",e)}
 f,e:=legacyObject(next);if e!=nil||!bytes.Contains(f["future_property"],[]byte("preserve")){t.Fatal("unknown root lost")}
 if e=json.Unmarshal(f["users"],&users);e!=nil{t.Fatal(e)}
 v,e:=legacyObject(users[0]);if e!=nil||!bytes.Contains(v["future_user_property"],[]byte("17")){t.Fatal("unknown user data lost")}
 if digest2,e:=ApplyLegacyPartition(path,spec,ok,ok);e!=nil||digest2!=digest{t.Fatal("replay failed",e)}
 if e=os.WriteFile(path,append(next,'\n'),0600);e!=nil{t.Fatal(e)}
 if _,e=ApplyLegacyPartition(path,spec,ok,func()error{t.Fatal("foreign config accepted");return nil});e==nil{t.Fatal("foreign config overwritten")}
 if e=os.Chmod(legacyPartitionPath(path),0644);e!=nil{t.Fatal(e)}
 if !LegacyPartitionOnHold(path,"other"){t.Fatal("unsafe marker reopened admission")}
}

func TestSharedQuotaLegacyAuthorityGuard(t *testing.T){
 path:=filepath.Join(t.TempDir(),"config.json")
 cfg:=Default();cfg.ServerID=NewID()
 user:=UserConfig{Username:"fixture",Password:"fixture-private",AccountID:NewID(),PeriodID:NewID(),SubToken:NewID(),QuotaGB:8,SQLiteMeter:&SQLiteBinding{Directory:"/fixture/private",Store:NewID()}}
 cfg.Users=[]UserConfig{user}
 if e:=cfg.SaveTo(path);e!=nil{t.Fatal(e)}
 op:=NewID()
 cfg.Users[0].SharedLegacyOperation=op
 if e:=cfg.Save();!errors.Is(e,ErrSharedLegacyAuthority){t.Fatal("ordinary save installed marker",e)}
 raw,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 spec:=LegacyPartitionSpec{Account:user.AccountID,Period:user.PeriodID,User:user.Username,Server:cfg.ServerID,Store:user.SQLiteMeter.Store,Operation:op,BeforeSHA:legacyDigest(raw),TotalGB:8,LocalGB:3}
 ok:=func()error{return nil}
 if _,e=ApplyLegacyPartition(path,spec,ok,ok);e!=nil{t.Fatal(e)}
 // TEST ONLY, exercises persistence after the future completed cutover.
 if e=os.Remove(legacyPartitionPath(path));e!=nil{t.Fatal(e)}
 cfg,e=LoadFrom(path);if e!=nil{t.Fatal(e)}
 h,e:=LegacyAuthorityDigest(cfg,user.AccountID,op);if e!=nil{t.Fatal(e)}
 cfg.Users=append(cfg.Users,UserConfig{Username:"other",Password:"unrelated",AccountID:NewID(),PeriodID:NewID(),SubToken:NewID()})
 if e=cfg.Save();e!=nil{t.Fatal(e)}
 if n,e:=LegacyAuthorityDigest(cfg,user.AccountID,op);e!=nil||n!=h{t.Fatal("unrelated account changed binding",e)}
 for _,change:=range []func(*Config){
  func(c *Config){c.Users[0].SharedLegacyOperation=""},
  func(c *Config){c.Users[0].Password="new"},
  func(c *Config){c.Users[0].QuotaGB=8},
  func(c *Config){c.Users[1].SubToken=user.SubToken},
  func(c *Config){c.Users=c.Users[1:]},
  func(c *Config){c.PublicAddress="other.example"},
 }{
  c,e:=LoadFrom(path);if e!=nil{t.Fatal(e)};change(c)
  if e=c.Save();!errors.Is(e,ErrSharedLegacyAuthority){t.Fatal("independent authority change accepted",e)}
 }
 fresh,e:=LoadFrom(path);if e!=nil{t.Fatal(e)}
 if e=fresh.CommitQuiescedFile(func(*Config)error{t.Fatal("carry callback entered");return nil});!errors.Is(e,ErrSharedLegacyAuthority){t.Fatal("independent carry accepted",e)}
 restore:=Default()
 if e=restore.SaveTo(path);!errors.Is(e,ErrSharedLegacyAuthority){t.Fatal("ordinary restore replaced protected authority",e)}
}
