package handlers

import (
 "bytes"
 "context"
 "errors"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)

func freshSharedQuotaConfig(t *testing.T)*config.Config{
 t.Helper()
 cfg,_:=finiteFixture25(t)
 cfg.Users=nil
 cfg.Archived=nil
 cfg.ServerID=sharedquota.ID()
 ok16(t,cfg.SaveTo(filepath.Join(t.TempDir(),"fresh.json")))
 return cfg
}
func TestSharedQuotaEmptyPoolFirstGrantAndReplay(t *testing.T){
 c:=freshSharedQuotaConfig(t);ctx:=context.Background()
 before,e:=os.ReadFile(c.Path());ok16(t,e)
 dir:=finiteLedgerDirectory(c,c.Path())
 ok16(t,PrepareEmptyFederationPool(ctx,c,true))
 ok16(t,(FederatedNode{Cfg:c}).checkReadiness(c.ServerID,func(string)error{return nil}))
 id:=digest([]byte(c.ServerID+"/finite-pool-v1"))[:32]
 s,e:=quota.Open(ctx,dir,c.ServerID,id);ok16(t,e)
 k:=quota.Key{Account:sharedquota.ID(),Period:sharedquota.ID()}
 if _,e=s.Read(ctx,k);e==nil{t.Fatal("unexpected opening or dummy account")}
 ok16(t,s.NewFederatedPeriod(ctx,k,100,time.Now().Add(time.Hour).Unix()))
 ok16(t,s.ReserveNative(ctx,k,"first","up",100))
 if e=s.ReserveNative(ctx,k,"over","up",1);!errors.Is(e,quota.ErrBudget){t.Fatal("pool did not enforce grant cap",e)}
 ok16(t,s.Settle(ctx,k,"first",73))
 ok16(t,s.Close())
 ok16(t,PrepareEmptyFederationPool(ctx,c,false))
 s,e=quota.Open(ctx,dir,c.ServerID,id);ok16(t,e)
 a,e:=s.Read(ctx,k);ok16(t,e)
 if a.Confirmed!=73||a.Pending!=0{t.Fatal("existing accounting reset",a)}
 ok16(t,s.Close())
 after,e:=os.ReadFile(c.Path());ok16(t,e)
 if !bytes.Equal(before,after){t.Fatal("configuration rewritten")}
 // Existing authority must never be recreated if the canonical database vanishes.
 ok16(t,os.Rename(dir,dir+".retained"))
 if PrepareEmptyFederationPool(ctx,c,true)==nil{t.Fatal("missing published database recreated")}
 if _,e=os.Lstat(dir);!os.IsNotExist(e){t.Fatal("canonical database replaced",e)}
 ok16(t,os.Rename(filepath.Dir(dir),filepath.Dir(dir)+".retained"))
 if PrepareEmptyFederationPool(ctx,c,false)==nil{t.Fatal("missing pool recreated after enrollment")}
}
func TestSharedQuotaEmptyPoolRejectsExistingOrUnsafeNode(t *testing.T){
 ctx:=context.Background()
 t.Run("ordinary active account",func(t *testing.T){
  c,_:=finiteFixture25(t)
  if PrepareEmptyFederationPool(ctx,c,true)==nil{t.Fatal("ordinary account accepted")}
 })
 t.Run("archived account",func(t *testing.T){
  c:=freshSharedQuotaConfig(t)
  c.Archived=[]config.ArchivedUser{{UserConfig:config.UserConfig{Username:"previous"},Reason:"expired"}}
  ok16(t,c.Save())
  if PrepareEmptyFederationPool(ctx,c,true)==nil{t.Fatal("archived account accepted")}
 })
 t.Run("no enabled front",func(t *testing.T){
  c:=freshSharedQuotaConfig(t)
  for i:=range c.Tunnels{if c.Tunnels[i].Transport==config.TransportNaive{c.Tunnels[i].Enabled=false}}
  ok16(t,c.Save())
  if PrepareEmptyFederationPool(ctx,c,true)==nil{t.Fatal("disabled front accepted")}
 })
 t.Run("pending recovery",func(t *testing.T){
  c:=freshSharedQuotaConfig(t);ok16(t,os.WriteFile(c.Path()+".carry.pending",[]byte("{}"),0600))
  if PrepareEmptyFederationPool(ctx,c,true)==nil{t.Fatal("pending recovery accepted")}
 })
 t.Run("symlinked pool",func(t *testing.T){
  c:=freshSharedQuotaConfig(t);dir:=finiteLedgerDirectory(c,c.Path())
  target:=t.TempDir();ok16(t,os.Symlink(target,filepath.Dir(dir)))
  if PrepareEmptyFederationPool(ctx,c,true)==nil{t.Fatal("symlinked pool accepted")}
  entries,e:=os.ReadDir(target);ok16(t,e);if len(entries)!=0{t.Fatal("symlink target changed")}
 })
}

func TestSharedQuotaEmptyPoolBindingIsDurable(t *testing.T){
 c:=freshSharedQuotaConfig(t)
 ctx:=context.Background()
 ok16(t,BindEmptyFederationNative(ctx,c,true))
 fresh,e:=config.LoadFrom(c.Path());ok16(t,e)
 native:=fresh.GetTunnel("vless")
 b:=config.CanonicalFederationPool(c.Path(),c.ServerID)
 if native==nil||native.VLESS.FederationPool==nil||*native.VLESS.FederationPool!=b||len(fresh.Users)!=0{t.Fatal("empty native authority not persisted")}
 ok16(t,BindEmptyFederationNative(ctx,fresh,false))
 ok16(t,os.Rename(filepath.Dir(b.Directory),filepath.Dir(b.Directory)+".retained"))
 if BindEmptyFederationNative(ctx,fresh,true)==nil{t.Fatal("persisted binding allowed pool recreation")}
}
