package coreplan

import (
 "encoding/json"
 "net/url"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/protocols"
)

func TestTrustTunnelPlan(t *testing.T) {
 for _, proto:=range []string{"trusttunnel","trusttunnel-quic"}{
  t.Run(proto,func(t *testing.T){
   o:=Options{Protocol:proto,Host:"vpn.example.test",Port:8443,Cert:"/cert.pem",Key:"/key.pem"}
   st,e:=NewState();if e!=nil{t.Fatal(e)}
   clients:=[]Client{{Name:"alice",Secret:"secret-a"},{Name:"bob",Secret:"secret-b"}}
   b,e:=GenerateFor(o,&st,clients);if e!=nil{t.Fatal(e)}
   again,e:=GenerateFor(o,&st,clients);if e!=nil||string(b.Server)!=string(again.Server){t.Fatal("unstable credentials")}
   a,e:=url.Parse(b.Clients[0]);if e!=nil{t.Fatal(e)};z,e:=url.Parse(b.Clients[1]);if e!=nil{t.Fatal(e)}
   pw,ok:=a.User.Password();other,_:=z.User.Password()
   quic:=proto=="trusttunnel-quic"
   if a.Scheme!="trusttunnel"||a.User.Username()!="alice"||!ok||pw==""||pw==other||a.Query().Get("sni")!="vpn.example.test"||(a.Query().Get("quic")=="true")!=quic{t.Fatal("invalid link")}
   var server struct{Listeners []struct{Network []string;Users []struct{Username,Password string}};Rules []string}
   if e=json.Unmarshal(b.Server,&server);e!=nil{t.Fatal(e)}
   net:="tcp";if quic{net="udp"}
   if len(server.Listeners)!=1||len(server.Listeners[0].Network)!=1||server.Listeners[0].Network[0]!=net||len(server.Listeners[0].Users)!=2||server.Listeners[0].Users[0].Password!=pw{t.Fatal("invalid server user/transport")}
   if !protocols.Allowed(proto,false,false)||protocols.Allowed(proto,true,false)||protocols.Allowed(proto,false,true){t.Fatal("unsafe eligibility")}
   o.Cert="";if Validate(&o)==nil{t.Fatal("TLS not required")}
  })
 }
}
