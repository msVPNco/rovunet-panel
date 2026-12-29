package transport

import (
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
)
func sharedHTTPSConfig(t *testing.T)*config.Config{
 t.Helper()
 cfg:=config.Default()
 cfg.Tunnels=[]config.TunnelConfig{{Tag:"naive",Transport:config.TransportNaive,Enabled:true,Backend:config.BackendSOCKS,Domain:"shared-fixture.example.com",Naive:&config.NaiveConfig{Port:443,Email:"owner@example.com",DecoyURL:"http://127.0.0.1:29999",User:"fixture",Password:"fixture-only"}}}
 return cfg
}
func TestSharedQuotaPublicRouteOptIn(t *testing.T){
 cfg:=sharedHTTPSConfig(t);front:=cfg.GetTunnel("naive")
 before,e:=buildNaiveForConfig(front,cfg);if e!=nil{t.Fatal(e)}
 if strings.Contains(before,"127.0.0.1:17895"){t.Fatal("route enabled by default")}
 cfg.SharedSubscriptionFront=front.Tag
 body,e:=buildNaiveForConfig(front,cfg);if e!=nil{t.Fatal(e)}
 for _,part:=range []string{"file_server @rovunet_legacy_sub","reverse_proxy @rovunet_shared_sub 127.0.0.1:17895","respond @rovunet_invalid_sub 404","respond @rovunet_v2 404","tls owner@example.com","forward_proxy"}{if !strings.Contains(body,part){t.Fatal("missing route",part)}}
 if strings.Index(body,"file_server @rovunet_legacy_sub")>strings.Index(body,"reverse_proxy @rovunet_shared_sub")||!strings.Contains(body,"Cache-Control \"no-store\""){t.Fatal("legacy authority priority or cache policy changed")}
 if body!=strings.Replace(before,subscriptionRouteLines(),sharedSubscriptionRouteLines(),1){t.Fatal("non-subscription Caddy configuration changed")}
 path:=filepath.Join(t.TempDir(),"config.json");if e=cfg.SaveTo(path);e!=nil{t.Fatal(e)}
 prior,e:=config.LoadFrom(path);if e!=nil{t.Fatal(e)}
 if prior.SharedSubscriptionFront!="naive"{t.Fatal("route flag not persisted")}
 cfg.SharedSubscriptionFront="";if e=cfg.Save();e!=nil{t.Fatal(e)}
 if e=prior.RefreshIfChanged();e!=nil||prior.SharedSubscriptionFront!=""{t.Fatal("flag not cleared on reload",e)}
 cfg.SharedSubscriptionFront="naive";cfg.SubscriptionV2=true
 if _,e=buildNaiveForConfig(front,cfg);e==nil{t.Fatal("independent v2 authority silently replaced")}
 cfg.SubscriptionV2=false
 cfg.Tunnels=append(cfg.Tunnels,config.TunnelConfig{Tag:"vless",Transport:config.TransportVLESS,Backend:config.BackendDirect,Domain:front.Domain,Enabled:true,VLESS:&config.VLESSConfig{Front:front.Tag,Path:"/sub/conflict",Port:2053}})
 if _,e=buildNaiveForConfig(front,cfg);e==nil{t.Fatal("existing tunnel path overlap accepted")}
}
func TestSharedQuotaPublicRouteEmitFixture(t *testing.T){
 dest:=os.Getenv("ROVUNET_SHARED_HTTPS_CADDYFILE");if dest==""{t.Skip("real HTTPS fixture only")}
 cfg:=sharedHTTPSConfig(t)
 before,e:=buildNaiveForConfig(cfg.GetTunnel("naive"),cfg);if e!=nil{t.Fatal(e)}
 candidate,e:=PlanSharedSubscriptionActivation(cfg,"naive",[]byte(before));if e!=nil{t.Fatal(e)}
 cfg.SharedSubscriptionFront="naive"
 body,e:=buildNaiveForConfig(cfg.GetTunnel("naive"),cfg);if e!=nil{t.Fatal(e)}
 if string(candidate)!=body{t.Fatal("preflight and generator differ")}
 if e=os.WriteFile(dest,candidate,0600);e!=nil{t.Fatal(e)}
}
