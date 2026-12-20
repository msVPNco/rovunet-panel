package clientexport

import (
 "encoding/base64"
 "net/url"
 "strings"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/clientcfg"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/geocountry"
)
func TestCountryLabelKeepsNativePayloadAndStandardParameters(t *testing.T){
 fields:=make([]string,clientcfg.TotalFieldsV33);for i:=range fields{fields[i]="x"};fields[clientcfg.FName]="VLESS"
 for _,prefix:=range []string{"rovunet://","slipnet://","veyra://"}{
  original:=prefix+base64.StdEncoding.EncodeToString([]byte(strings.Join(fields,"|")))
  result:=labelCountry(original,"PL","vless");raw,e:=base64.StdEncoding.DecodeString(strings.TrimPrefix(result,prefix));if e!=nil{t.Fatal(e)};out:=strings.Split(string(raw),"|")
  if out[clientcfg.FName]!="🇵🇱 [PL] VLESS"{t.Fatal("native name missing")};out[clientcfg.FName]=fields[clientcfg.FName];if strings.Join(out,"|")!=strings.Join(fields,"|"){t.Fatal("native payload changed")}
 }
 for _,scheme:=range []string{"vless","ss","trojan","hysteria2","tuic","anytls","mieru","wireguard"}{
  original:=scheme+"://user@host:443?z=%2F&a=a%2Bb#Original";result:=labelCountry(original,"DE","test")
  if !strings.HasPrefix(result,strings.Split(original,"#")[0]+"#"){t.Fatal("URI parameters changed")};u,e:=url.Parse(result);if e!=nil||u.Fragment!="🇩🇪 [DE] Original"{t.Fatal("URI name lost")}
 }
 if labelCountry("[Interface]\nPrivateKey=secret","DE","wg")!="[Interface]\nPrivateKey=secret"{t.Fatal("file changed")}
}
func TestBuildCountryIsPresentationOnly(t *testing.T){
 cfg:=&config.Config{PublicAddress:"192.0.2.1",ServerID:"geo",Backends:config.DefaultBackends()}
 if e:=cfg.SaveTo(t.TempDir()+"/config.json");e!=nil{t.Fatal(e)}
 user:=config.UserConfig{Username:"",Password:"fixture"};tunnels:=[]config.TunnelConfig{{Tag:"soar",Enabled:true,Transport:config.TransportSoar,Backend:config.BackendDirect,Domain:"r.example.test",Soar:&config.SoarConfig{PublicKey:strings.Repeat("ab",32)}}}
 before,e:=Build(cfg,user,tunnels,Options{Format:"rovunet"});if e!=nil||len(before)!=1{t.Fatalf("baseline %d %v",len(before),e)}
 if e=geocountry.Save(cfg.Path(),geocountry.State{Version:1,ServerID:"geo",Country:"PL",Source:"manual",Checked:time.Now()});e!=nil{t.Fatal(e)}
 after,e:=Build(cfg,user,tunnels,Options{Format:"rovunet"});if e!=nil||len(after)!=1||after[0].ID!=before[0].ID||after[0].Link!=labelCountry(before[0].Link,"PL",before[0].ID){t.Fatalf("country did not preserve the feed identity: %v",e)}
}
