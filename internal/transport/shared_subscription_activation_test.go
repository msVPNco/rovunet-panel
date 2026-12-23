package transport

import (
 "encoding/json"
 "strings"
 "testing"
)
func TestSharedSubscriptionActivationPlan(t *testing.T){
 cfg:=sharedHTTPSConfig(t)
 current,e:=buildNaiveForConfig(cfg.GetTunnel("naive"),cfg);if e!=nil{t.Fatal(e)}
 original,_:=json.Marshal(cfg)
 next,e:=PlanSharedSubscriptionActivation(cfg,"naive",[]byte(current))
 if e!=nil{t.Fatal(e)}
 if string(next)!=strings.Replace(current,subscriptionRouteLines(),sharedSubscriptionRouteLines(),1){t.Fatal("unrelated route changed")}
 after,_:=json.Marshal(cfg);if string(original)!=string(after){t.Fatal("input configuration mutated")}
 for _,tc:=range []struct{name,tag,body string}{
  {"custom","naive",current+"\n# custom\n"},{"wrong-tag","other",current},{"missing-route","naive",strings.Replace(current,subscriptionRouteLines(),"",1)},
 }{
  t.Run(tc.name,func(t *testing.T){if _,e:=PlanSharedSubscriptionActivation(cfg,tc.tag,[]byte(tc.body));e==nil{t.Fatal("unsafe candidate accepted")}})
 }
 cfg.Warp.Enabled=true;if _,e=PlanSharedSubscriptionActivation(cfg,"naive",[]byte(current));e==nil{t.Fatal("WARP front accepted")};cfg.Warp.Enabled=false
 cfg.SubscriptionV2=true;if _,e=PlanSharedSubscriptionActivation(cfg,"naive",[]byte(current));e==nil{t.Fatal("V2 authority accepted")};cfg.SubscriptionV2=false
 cfg.SharedSubscriptionFront="naive";if _,e=PlanSharedSubscriptionActivation(cfg,"naive",[]byte(current));e==nil{t.Fatal("already enabled state adopted")};cfg.SharedSubscriptionFront=""
 // An automatically locked front must preserve its existing credential and
 // recovered decoy rather than replacing them with new random values.
 front:=cfg.GetTunnel("naive");front.Naive.User="";front.Naive.Password=""
 current,e=buildNaiveForConfig(front,cfg);if e!=nil{t.Fatal(e)}
 front.Naive.DecoyURL=""
 next,e=PlanSharedSubscriptionActivation(cfg,"naive",[]byte(current));if e!=nil{t.Fatal(e)}
 if string(next)!=strings.Replace(current,subscriptionRouteLines(),sharedSubscriptionRouteLines(),1)||front.Naive.DecoyURL!=""{t.Fatal("locked credential or decoy changed")}
}
