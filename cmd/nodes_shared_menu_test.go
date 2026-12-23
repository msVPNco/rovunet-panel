package cmd

import (
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/menu"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)
func TestSharedQuotaVPSMenuSnapshot(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"manager");now:=time.Now()
 view,e:=vpsMenuSnapshot(dir,now);if e!=nil||view.Initialized{t.Fatal("fresh state not recognized",e)}
 if _,e=os.Lstat(dir);!os.IsNotExist(e){t.Fatal("read-only view created state")}
 if e=os.Mkdir(dir,0700);e!=nil{t.Fatal(e)}
 if _,e=vpsMenuSnapshot(dir,now);e==nil{t.Fatal("partial state treated as fresh")}
 key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
 l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(key.Public().(ed25519.PublicKey))}
 add:=func()string{t.Helper();pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)};id:=sharedquota.ID();if e=l.AddNode(sharedquota.Node{ID:id,Host:"node.invalid",Port:22,SSHKey:"/private/fixture",KnownHosts:"/private/known",PublicKey:pub});e!=nil{t.Fatal(e)};return id}
 first,second:=add(),add()
 id,e:=l.Create("account",4,now.Add(time.Hour));if e!=nil{t.Fatal(e)}
 if e=l.SetAuto(id,&sharedquota.AutoPolicy{AllNodes:true,ChunkGB:1});e!=nil{t.Fatal(e)}
 if _,e=l.Allocate(id,first,4,now);e!=nil{t.Fatal(e)}
 if e=l.RecordHealth(second,true,now);e!=nil{t.Fatal(e)}
 if e=l.Retire(first);e!=nil{t.Fatal(e)}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 view,e=vpsMenuSnapshot(dir,now);if e!=nil||!view.Initialized||len(view.Rows)!=2||!view.Rows[0].Retired||view.Rows[0].ClosingGB!=4||view.Rows[0].ReservedGB!=4||view.Rows[1].State!="ready"||view.UnfundedAccounts!=1{t.Fatal("wrong management status",e)}
 view,e=vpsMenuSnapshot(dir,now.Add(sharedquota.NodeHealthTTL+time.Second));if e!=nil||view.Rows[1].State!="stale"||view.UnfundedAccounts!=0{t.Fatal("stale health incorrectly reported",e)}
}

func TestSharedQuotaVPSAccountAndLegacyAudit(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"manager");now:=time.Now()
 if e:=os.Mkdir(dir,0700);e!=nil{t.Fatal(e)}
 key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
 l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(key.Public().(ed25519.PublicKey))}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 if _,e=createVPSAccount(dir,menu.VPSAccountCreate{Name:"bad\nname",GB:5,Days:30},now);e==nil{t.Fatal("control character accepted")}
 if loaded,_,e:=loadManager(dir);e!=nil||len(loaded.Accounts)!=0{t.Fatal("failed creation persisted",e)}
 id,e:=createVPSAccount(dir,menu.VPSAccountCreate{Name:"fixture",GB:5,Days:30},now);if e!=nil{t.Fatal(e)}
 loaded,_,e:=loadManager(dir);if e!=nil{t.Fatal(e)}
 original:=*loaded.Account(id);if original.Auto==nil||!original.Auto.AllNodes||original.Auto.ChunkGB!=1{t.Fatal("account policy missing")}
 view,e:=vpsMenuSnapshot(dir,now);if e!=nil||len(view.Accounts)!=1||!view.Accounts[0].AllNodes||view.Accounts[0].ID!=id{t.Fatal("account view missing",e)}
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Renew(id,6,now.Add(time.Hour),now)});e==nil{t.Fatal("active renewal accepted")}
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Revoke(id)});e!=nil{t.Fatal(e)}
 if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Renew(id,6,now.Add(time.Hour),now)});e!=nil{t.Fatal(e)}
 loaded,_,e=loadManager(dir);if e!=nil{t.Fatal(e)}
 a:=loaded.Account(id);if a.ID!=id||a.Token!=original.Token||a.Period==original.Period||len(a.History)!=1||a.Auto==nil||!a.Auto.AllNodes||a.QuotaGB!=6{t.Fatal("renewal changed identity or history")}
 makeUser:=func(gb int)config.UserConfig{return config.UserConfig{AccountID:sharedquota.ID(),SubToken:sharedquota.ID(),PeriodID:sharedquota.ID(),QuotaGB:gb}}
 bound,unbound,unlimited:=makeUser(2),makeUser(3),makeUser(0);bound.SQLiteMeter=&config.SQLiteBinding{Directory:"/fixture",Store:"fixture"};unlimited.SubToken=a.Token
 cfg:=&config.Config{Users:[]config.UserConfig{bound,unbound,unlimited},Archived:[]config.ArchivedUser{{UserConfig:makeUser(1)}}}
 audit:=legacyVPSAudit(cfg,loaded)
 if audit.Active!=3||audit.Archived!=1||audit.BoundFinite!=1||audit.UnboundFinite!=1||audit.UnlimitedOrSpecial!=1||audit.IdentityConflict!=1{t.Fatal("incorrect legacy inventory",audit)}
 if _,e=verifiedVPSAccountLinks(context.Background(),dir,id);e==nil{t.Fatal("noninstalled fixture provided public links")}
}
