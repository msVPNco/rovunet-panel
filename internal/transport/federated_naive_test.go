package transport

import (
 "context"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/binary"
 "github.com/msVPNco/rovunet-panel/internal/config"
)
func sharedQuotaDedicatedFrontFixture(t *testing.T)*config.Config{
 t.Helper()
 cfg:=config.Default();cfg.ServerID=config.NewID()
 if e:=cfg.SaveTo(filepath.Join(t.TempDir(),"config.json"));e!=nil{t.Fatal(e)}
 b:=config.CanonicalFederationPool(cfg.Path(),cfg.ServerID)
 cfg.Tunnels=[]config.TunnelConfig{
  {Tag:"naive",Transport:config.TransportNaive,Enabled:true,Backend:config.BackendSOCKS,Domain:"node.example.com",Naive:&config.NaiveConfig{Port:443,Email:"owner@example.com",DecoyURL:"https://www.wikipedia.org"}},
  {Tag:"vless",Transport:config.TransportVLESS,Enabled:true,Backend:config.BackendDirect,Domain:"node.example.com",VLESS:&config.VLESSConfig{Port:2053,Path:"/api/fixture",Front:"naive",SecretFile:"/etc/rovunet/vless.secret",FederationPool:&b}},
 }
 return cfg
}
func TestSharedQuotaDedicatedFrontNoUnmeteredProxy(t *testing.T){
 cfg:=sharedQuotaDedicatedFrontFixture(t);front:=cfg.GetTunnel("naive")
 body,e:=buildNaiveForConfig(front,cfg);if e!=nil{t.Fatal(e)}
 for _,want:=range []string{"node.example.com:443","reverse_proxy /api/fixture 127.0.0.1:2053","tls owner@example.com","respond @rovunet_v2 404"}{
  if !strings.Contains(body,want){t.Fatal("missing dedicated front setting",want)}
 }
 for _,forbidden:=range []string{"forward_proxy","basic_auth","tls_insecure_skip_verify","tls internal"}{
  if strings.Contains(body,forbidden){t.Fatal("unmetered or insecure front configuration",forbidden)}
 }
 // Even a later ordinary user cannot turn the dedicated front into
 // an unmetered CONNECT proxy via normal Caddyfile regeneration.
 cfg.Users=[]config.UserConfig{{Username:"ordinary",Password:"retained"}}
 next,e:=buildNaiveForConfig(front,cfg);if e!=nil||next!=body{t.Fatal("dedicated front changed for ordinary user",e)}
 cfg.GetTunnel("vless").VLESS.Front="naive";front.Naive.User="ordinary";front.Naive.Password="retained"
 if _,e=buildNaiveForConfig(front,cfg);e==nil{t.Fatal("unexpected front credential adopted")}
}
func TestSharedQuotaDedicatedFrontActualCaddyFixture(t *testing.T){
 dir:=os.Getenv("ROVUNET_DEDICATED_NAIVE_FIXTURE");if dir==""{t.Skip("reviewed runtime fixture only")}
 bin:=filepath.Join(dir,"caddy-naive");if e:=binary.VerifyDedicatedNaiveRuntimeFile(bin);e!=nil{t.Fatal(e)}
 cfg:=sharedQuotaDedicatedFrontFixture(t)
 body,e:=buildNaiveForConfig(cfg.GetTunnel("naive"),cfg);if e!=nil{t.Fatal(e)}
 home:=t.TempDir();path:=filepath.Join(home,"Caddyfile")
 if e=os.WriteFile(path,[]byte(body),0600);e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,bin,"validate","--config",path,"--adapter","caddyfile")
 cmd.Env=append(os.Environ(),"HOME="+home,"XDG_DATA_HOME="+home,"XDG_CONFIG_HOME="+home)
 if out,e:=cmd.CombinedOutput();e!=nil{t.Fatal("actual reviewed engine rejected dedicated front",e,string(out))}
 t.Log("actual reviewed engine validated the dedicated TLS front; no listener or certificate issuance attempted")
}
