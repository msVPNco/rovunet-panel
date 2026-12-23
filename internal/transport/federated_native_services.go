package transport

import (
 "errors"
 "fmt"
 "path/filepath"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/service"
)

// DedicatedNativeServicePlan uses the audited generators rather than a second
// VLESS/Caddy implementation. The bootstrap stages exact files and separately
// verifies their systemd ownership before enabling them.
type DedicatedNativePlan struct{
 Native,Front *service.Unit
 Caddyfile []byte
 CaddyPath string
 Directories []string
}
func DedicatedNativeServices(cfg *config.Config)(DedicatedNativePlan,error){
 var zero DedicatedNativePlan
 if cfg==nil||len(cfg.Tunnels)!=2||len(cfg.Users)!=0||len(cfg.Archived)!=0{return zero,errors.New("dedicated empty native configuration required")}
 native:=cfg.GetTunnel("vless");front:=cfg.GetTunnel("naive")
 if native==nil||front==nil||native.VLESS==nil||native.VLESS.Port!=2053||native.VLESS.FederationPool==nil||front.Naive==nil||cfg.VLESSFront(native)!=front{return zero,errors.New("dedicated native listener/pool/front mismatch")}
 start,e:=buildVLESSExecStart(native,cfg);if e!=nil{return zero,e}
 body,e:=buildNaiveForConfig(front,cfg);if e!=nil{return zero,e}
 self,e:=config.SelfPath();if e!=nil{return zero,e}
 dir:=config.TunnelDir(front.Tag)
 caddyPath:=filepath.Join(dir,"Caddyfile")
 return DedicatedNativePlan{
  Native:dedicatedVLESSUnit(native,start),
  Front:dedicatedNaiveUnit(front,self,caddyPath),
  Caddyfile:[]byte(body),CaddyPath:caddyPath,
  Directories:[]string{config.DefaultTunnelDir,dir,filepath.Join(dir,".caddy-data"),filepath.Join(dir,".caddy-config")},
 },nil
}
func dedicatedVLESSUnit(t *config.TunnelConfig,start string)*service.Unit{
 return &service.Unit{Name:service.TunnelServiceName(t.Tag),Description:fmt.Sprintf("Rovunet Panel VLESS: %s",t.Tag),ExecStart:start,ExecReload:"/bin/kill -HUP $MAINPID",User:"root",Group:config.SystemGroup,After:"network-online.target",Restart:"always",UMask:"0077"}
}
func dedicatedNaiveUnit(t *config.TunnelConfig,self,path string)*service.Unit{
 dir:=filepath.Dir(path)
 return &service.Unit{Name:service.TunnelServiceName(t.Tag),Description:fmt.Sprintf("Rovunet Panel NaiveProxy: %s",t.Tag),ExecStartPre:"+"+self+" subscriptions-before-serve",ExecStart:fmt.Sprintf("%s run --config %s --adapter caddyfile",filepath.Join(config.DefaultBinDir,"caddy-naive"),path),User:"root",Group:"root",After:"network.target",Restart:"always",WorkingDir:dir,UMask:"0077",Environment:[]string{"XDG_DATA_HOME="+filepath.Join(dir,".caddy-data"),"XDG_CONFIG_HOME="+filepath.Join(dir,".caddy-config")}}
}
func isDedicatedNaive(t *config.TunnelConfig,cfg *config.Config)bool{
 for _,v:=range cfg.Tunnels{if v.VLESS!=nil&&v.VLESS.FederationPool!=nil&&v.VLESS.Front==t.Tag{return true}}
 return false
}
