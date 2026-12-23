package transport

import (
 "strings"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/service"
)
func TestSharedQuotaDedicatedNativeServicePlan(t *testing.T){
 cfg:=sharedQuotaDedicatedFrontFixture(t)
 plan,e:=DedicatedNativeServices(cfg);if e!=nil{t.Fatal(e)}
 native,front:=service.RenderUnit(plan.Native),service.RenderUnit(plan.Front)
 for _,want:=range []string{"--listen 127.0.0.1:2053","--preview-quota-directory","--preview-quota-id","UMask=0077"}{
  if !strings.Contains(native,want){t.Fatal("strict unit missing",want,native)}
 }
 for _,want:=range []string{"ExecStartPre=+","subscriptions-before-serve","caddy-naive run --config "+plan.CaddyPath+" --adapter caddyfile","UMask=0077","Environment=XDG_DATA_HOME=","Environment=XDG_CONFIG_HOME="}{
  if !strings.Contains(front,want){t.Fatal("dedicated front unit missing",want)}
 }
 if strings.Contains(string(plan.Caddyfile),"forward_proxy"){t.Fatal("unmetered frontend")}
 next,e:=DedicatedNativeServices(cfg)
 if e!=nil||service.RenderUnit(next.Native)!=native||service.RenderUnit(next.Front)!=front||string(next.Caddyfile)!=string(plan.Caddyfile){t.Fatal("plan not deterministic",e)}
 cfg.Users=[]config.UserConfig{{Username:"existing"}}
 if _,e=DedicatedNativeServices(cfg);e==nil{t.Fatal("bootstrap plan adopted existing account")}
 cfg.Users=nil;cfg.GetTunnel("vless").VLESS.FederationPool=nil
 if _,e=DedicatedNativeServices(cfg);e==nil{t.Fatal("unbound native listener accepted")}
}
