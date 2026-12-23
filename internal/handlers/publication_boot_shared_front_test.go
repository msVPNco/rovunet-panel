package handlers

import (
 "bytes"
 "os"
 "path/filepath"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
)
func TestSharedQuotaFrontBootReadOnlyGate(t *testing.T){
 dir:=t.TempDir();path:=filepath.Join(dir,"config.json");rotation:=filepath.Join(dir,"rotation.json")
 cfg:=config.Default()
 cfg.Users=[]config.UserConfig{{Username:"fixture",Password:"fixture-only"}}
 if e:=cfg.SaveTo(path);e!=nil{t.Fatal(e)}
 // Minting during ExecStartPre would require a fenced Save. Reject it
 // now, then prove the ordinary refreshed snapshot can pass unchanged.
 cfg,e:=config.LoadFrom(path);if e!=nil{t.Fatal(e)}
 before,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 if e=checkSharedFrontBootReady(cfg,rotation);e==nil{t.Fatal("unminted identities accepted")}
 if after,e:=os.ReadFile(path);e!=nil||!bytes.Equal(before,after){t.Fatal("preflight wrote config",e)}
 if !mintIDs(cfg){t.Fatal("fixture should need ordinary mint")}
 if e=cfg.Save();e!=nil{t.Fatal(e)}
 if e=checkSharedFrontBootReady(cfg,rotation);e!=nil{t.Fatal(e)}
 stable,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 for _,pending:=range []string{path+".carry.pending",rotation}{
  if e=os.WriteFile(pending,[]byte("fixture pending"),0600);e!=nil{t.Fatal(e)}
  if e=checkSharedFrontBootReady(cfg,rotation);e==nil{t.Fatal("pending operation accepted")}
  if e=os.Remove(pending);e!=nil{t.Fatal(e)}
 }
 if actual,e:=os.ReadFile(path);e!=nil||!bytes.Equal(stable,actual){t.Fatal("gate changed persisted identity",e)}
 cfg.Users[0].SubToken="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
 if e=cfg.Save();e!=nil{t.Fatal(e)}
 if e=checkSharedFrontBootReady(cfg,rotation);e==nil{t.Fatal("uppercase token incompatible with exact route accepted")}
}
