package handlers

import (
 "bytes"
 "context"
 "errors"
 "net/netip"
 "os"
 "path/filepath"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/keys"
)
func TestSharedQuotaNativeConfigFreshAndRetry(t *testing.T){
 ctx:=context.Background();dir:=filepath.Join(t.TempDir(),"rovunet")
 in:=nativeConfigInput{"node.example.com","203.0.113.12","owner@example.com"}
 lookup:=func(_ context.Context,host string)([]netip.Addr,error){
  if host!=in.Domain{t.Fatal("unexpected DNS name",host)}
  return []netip.Addr{netip.MustParseAddr(in.IP)},nil
 }
 ok16(t,prepareNativeConfig(ctx,dir,in,lookup))
 path:=filepath.Join(dir,"config.json")
 cfg,e:=config.LoadFrom(path);ok16(t,e)
 native:=cfg.GetTunnel("vless");front:=cfg.VLESSFront(native)
 if !federation.ID(cfg.ServerID)||len(cfg.Users)!=0||len(cfg.Archived)!=0||len(cfg.Tunnels)!=2||cfg.PublicAddress!=in.IP||native==nil||native.VLESS.TLS||native.VLESS.CDN||front==nil||front.Domain!=in.Domain||front.Naive.Port!=443||front.Naive.User!=""||front.Naive.Password!=""{t.Fatal("incorrect dedicated native configuration")}
 secret,e:=keys.LoadVLESSSecret(native.VLESS.SecretFile);ok16(t,e)
 if native.VLESS.Path!=keys.VLESSDefaultPath(secret,in.Domain){t.Fatal("path does not match local secret")}
 raw,e:=os.ReadFile(path);ok16(t,e);oldSecret,e:=os.ReadFile(native.VLESS.SecretFile);ok16(t,e)
 ok16(t,prepareNativeConfig(ctx,dir,in,lookup))
 now,e:=os.ReadFile(path);ok16(t,e);newSecret,e:=os.ReadFile(native.VLESS.SecretFile);ok16(t,e)
 if !bytes.Equal(raw,now)||!bytes.Equal(oldSecret,newSecret){t.Fatal("retry changed server identity, config or secret")}
 // An explicit binding to the same pool is the one allowed later config
 // change during setup; no credentials/tunnels may change on this retry.
 b:=config.CanonicalFederationPool(path,cfg.ServerID)
 native.VLESS.FederationPool=&b;ok16(t,cfg.Save())
 ok16(t,prepareNativeConfig(ctx,dir,in,lookup))
 cfg.AddUser(config.UserConfig{Username:"previous",Password:"retained"})
 ok16(t,cfg.Save())
 raw,e=os.ReadFile(path);ok16(t,e)
 if prepareNativeConfig(ctx,dir,in,lookup)==nil{t.Fatal("existing account accepted")}
 now,e=os.ReadFile(path);ok16(t,e);if !bytes.Equal(raw,now){t.Fatal("existing user overwritten")}
}
func TestSharedQuotaNativeConfigDNSAndExistingStateFailures(t *testing.T){
 ctx:=context.Background()
 in:=nativeConfigInput{"node.example.com","203.0.113.12","owner@example.com"}
 good:=func(context.Context,string)([]netip.Addr,error){return []netip.Addr{netip.MustParseAddr(in.IP)},nil}
 for _,tc:=range []struct{name string;input nativeConfigInput;lookup nativeDNSLookup}{
  {"missing domain",nativeConfigInput{"","203.0.113.12","owner@example.com"},good},
  {"IP as domain",nativeConfigInput{"203.0.113.12","203.0.113.12","owner@example.com"},good},
  {"invalid email",nativeConfigInput{in.Domain,in.IP,"owner@example.com\nadmin off"},good},
  {"private IP",nativeConfigInput{in.Domain,"10.0.0.5",in.Email},good},
  {"DNS failure",in,func(context.Context,string)([]netip.Addr,error){return nil,errors.New("offline")}},
  {"wrong DNS",in,func(context.Context,string)([]netip.Addr,error){return []netip.Addr{netip.MustParseAddr("203.0.113.13")},nil}},
  {"mixed DNS",in,func(context.Context,string)([]netip.Addr,error){return []netip.Addr{netip.MustParseAddr(in.IP),netip.MustParseAddr("2001:db8::1")},nil}},
 }{t.Run(tc.name,func(t *testing.T){
  dir:=filepath.Join(t.TempDir(),"rovunet");if prepareNativeConfig(ctx,dir,tc.input,tc.lookup)==nil{t.Fatal("unsafe input admitted")}
  if _,e:=os.Lstat(dir);!os.IsNotExist(e){t.Fatal("config published after failed preflight")}
 })}
 t.Run("unknown config",func(t *testing.T){
  dir:=t.TempDir();path:=filepath.Join(dir,"config.json");old:=[]byte("existing")
  ok16(t,os.WriteFile(path,old,0600))
  if prepareNativeConfig(ctx,dir,in,good)==nil{t.Fatal("unknown existing installation adopted")}
  raw,e:=os.ReadFile(path);ok16(t,e);if !bytes.Equal(old,raw){t.Fatal("old config changed")}
 })
 t.Run("missing secret",func(t *testing.T){
  dir:=filepath.Join(t.TempDir(),"rovunet");ok16(t,prepareNativeConfig(ctx,dir,in,good))
  path:=filepath.Join(dir,nativeConfigSecretFile);ok16(t,os.Remove(path))
  if prepareNativeConfig(ctx,dir,in,good)==nil{t.Fatal("missing secret regenerated")}
  if _,e:=os.Lstat(path);!os.IsNotExist(e){t.Fatal("secret replaced")}
 })
 t.Run("wrong domain retry",func(t *testing.T){
  dir:=filepath.Join(t.TempDir(),"rovunet");ok16(t,prepareNativeConfig(ctx,dir,in,good))
  other:=in;other.Domain="other.example.com"
  if prepareNativeConfig(ctx,dir,other,good)==nil{t.Fatal("changed domain accepted")}
 })
 t.Run("symlink directory",func(t *testing.T){
  dir:=filepath.Join(t.TempDir(),"link");target:=t.TempDir();ok16(t,os.Symlink(target,dir))
  if prepareNativeConfig(ctx,dir,in,good)==nil{t.Fatal("symlink state accepted")}
  entries,e:=os.ReadDir(target);ok16(t,e);if len(entries)!=0{t.Fatal("symlink target modified")}
 })
}
