package cmd

import (
 "crypto/ed25519"
 "crypto/rand"
 "os"
 "path/filepath"
 "testing"
 "time"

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
