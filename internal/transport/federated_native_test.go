package transport

import (
 "path/filepath"
 "strings"
 "testing"
 "github.com/msVPNco/rovunet-panel/internal/config"
)
func TestSharedQuotaEmptyDedicatedUnitPinsStore(t *testing.T){
 c:=config.Default();c.ServerID=config.NewID()
 if e:=c.SaveTo(filepath.Join(t.TempDir(),"config.json"));e!=nil{t.Fatal(e)}
 b:=config.CanonicalFederationPool(c.Path(),c.ServerID)
 c.Tunnels=[]config.TunnelConfig{
  {Tag:"naive",Transport:config.TransportNaive,Enabled:true,Naive:&config.NaiveConfig{Port:443}},
  {Tag:"vless",Transport:config.TransportVLESS,Enabled:true,VLESS:&config.VLESSConfig{Port:2053,Path:"/ws",SecretFile:"/etc/rovunet/vless.secret",Front:"naive",FederationPool:&b}},
 }
 native:=c.GetTunnel("vless")
 line,e:=buildVLESSExecStart(native,c);if e!=nil{t.Fatal(e)}
 for _,part:=range []string{"--listen 127.0.0.1:2053","--preview-quota-directory "+b.Directory,"--preview-quota-id "+b.Store}{if !strings.Contains(line,part){t.Fatal("missing strict empty-unit configuration",part)}}
 c.Users=[]config.UserConfig{{Username:"ordinary",QuotaGB:0}}
 if _,e=buildVLESSExecStart(native,c);e==nil{t.Fatal("unlimited account on dedicated unit")}
 c.Users=nil
 wrong:=b;wrong.Store="other";native.VLESS.FederationPool=&wrong
 if _,e=buildVLESSExecStart(native,c);e==nil{t.Fatal("wrong authority accepted")}
 native.VLESS.FederationPool=&b;c.GetTunnel("naive").Enabled=false
 if _,e=buildVLESSExecStart(native,c);e==nil{t.Fatal("disabled front accepted")}
}
