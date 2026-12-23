package transport

import (
 "fmt"
 "os"
 "path/filepath"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/service"
)

// Only the root disposable-runner script invokes this helper. It seeds a
// legacy installation using the same generators as the test-overlay CLI,
// or models process interruption immediately after the journaled apply.
// It does not replace, disable or fake any CLI runtime proof.
func TestSharedQuotaFrontSystemdFixtureSeed(t *testing.T){
 mode:=os.Getenv("ROVUNET_SHARED_FRONT_FIXTURE_MODE")
 if mode==""{t.Skip("disconnected systemd fixture only")}
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Geteuid()!=0{t.Fatal("disposable root runner required")}
 a,e:=os.Stat("/proc/self/ns/net");if e!=nil{t.Fatal(e)}
 b,e:=os.Stat("/run/netns/rovunet-shared-front-fixture");if e!=nil||!os.SameFile(a,b){t.Fatal("isolated namespace required")}
 const token="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
 path:=filepath.Join(config.TunnelDir("naive"),"Caddyfile")
 if mode=="seed"{
  unitPath:="/etc/systemd/system/rovunet-naive.service"
  for _,p:=range []string{config.DefaultConfigFile,path,unitPath}{if _,e=os.Lstat(p);!os.IsNotExist(e){t.Fatal("existing fixture path refused")}}
  cfg:=config.Default()
  cfg.PublicAddress="203.0.113.7"
  cfg.ServerID="55555555555555555555555555555555"
  cfg.Users=[]config.UserConfig{{Username:"fixture-alice",Password:"fixture-password-123",SubToken:token,AccountID:"cccccccccccccccccccccccccccccccc",PeriodID:"dddddddddddddddddddddddddddddddd"}}
  cfg.Tunnels=[]config.TunnelConfig{{Tag:"naive",Transport:config.TransportNaive,Enabled:true,Backend:config.BackendSOCKS,Domain:"shared-fixture.example.com",Naive:&config.NaiveConfig{Port:443,Email:"owner@example.com",DecoyURL:"http://127.0.0.1:29999",User:"fixture-alice",Password:"fixture-password-123"}}}
  if e=cfg.ValidateImported();e!=nil{t.Fatal(e)}
  if e=cfg.SaveTo(config.DefaultConfigFile);e!=nil{t.Fatal(e)}
  body,e:=buildNaiveForConfig(cfg.GetTunnel("naive"),cfg);if e!=nil{t.Fatal(e)}
  if e=os.MkdirAll(filepath.Dir(path),0700);e!=nil{t.Fatal(e)}
  if e=os.WriteFile(path,[]byte(body),0600);e!=nil{t.Fatal(e)}
  name:=service.TunnelServiceName("naive")
  unit:=service.RenderUnit(&service.Unit{Name:name,Description:"Rovunet Panel NaiveProxy: naive",ExecStartPre:"+/usr/local/bin/rovunet subscriptions-before-serve",ExecStart:fmt.Sprintf("/usr/local/bin/caddy-naive run --config %s --adapter caddyfile",path),User:"root",Group:"root",After:"network.target",Restart:"always",WorkingDir:filepath.Dir(path)})
  if e=os.WriteFile(unitPath,[]byte(unit),0644);e!=nil{t.Fatal(e)}
  if e=os.Chmod(unitPath,0644);e!=nil{t.Fatal(e)}
  return
 }
 if mode!="interrupt"{t.Fatal("unknown fixture mode")}
 maintenance,e:=config.LockSharedFrontMaintenance(config.DefaultConfigFile,true);if e!=nil{t.Fatal(e)};defer maintenance()
 operation,e:=config.LockSharedFrontOperation(config.DefaultConfigFile);if e!=nil{t.Fatal(e)};defer operation()
 cfg,e:=config.Load();if e!=nil{t.Fatal(e)}
 old,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 next,e:=PlanSharedSubscriptionActivation(cfg,"naive",old);if e!=nil{t.Fatal(e)}
 samples:=[]string{token+".json",token+".windows.json",token+".status.json",token+".windows.status.json"}
 for _,name:=range samples{if st,e:=os.Stat(filepath.Join(SubscriptionDir,"sub",name));e!=nil||!st.Mode().IsRegular(){t.Fatal("legacy fixture sample missing",e)}}
 if e=config.PrepareSharedFrontPublication(cfg,path,"naive",old,next,samples...);e!=nil{t.Fatal(e)}
 if e=config.ApplySharedFrontPublication(cfg.Path(),path,"naive",true);e!=nil{t.Fatal(e)}
}
