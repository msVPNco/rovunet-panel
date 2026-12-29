package transport

import (
 "encoding/json"
 "errors"
 "strings"

 "github.com/msVPNco/rovunet-panel/internal/config"
)

// PlanSharedSubscriptionActivation renders the first existing HTTPS authority
// without writing configuration. Require byte-for-byte agreement with the
// existing generator before changing only the subscription route. A custom,
// stale or previously modified Caddyfile must not be silently adopted.
func PlanSharedSubscriptionActivation(cfg *config.Config, tag string, current []byte) ([]byte,error) {
 if cfg==nil || cfg.SharedSubscriptionFront!="" || cfg.SubscriptionV2 || cfg.Warp.Enabled {
  return nil,errors.New("shared front preflight requires an unmodified ordinary legacy root front")
 }
 if config.ValidateTagName(tag)!=nil || cfg.ValidateImported()!=nil || cfg.ValidateSubscriptionTokens()!=nil {
  return nil,errors.New("invalid installed configuration")
 }
 // Work on a private copy: neither the caller nor its disk snapshot changes.
 raw,e:=json.Marshal(cfg);if e!=nil{return nil,errors.New("configuration cannot be copied")}
 var next config.Config
 if e=json.Unmarshal(raw,&next);e!=nil{return nil,errors.New("configuration cannot be copied")}
 t:=next.GetTunnel(tag)
 if t==nil || t.Transport!=config.TransportNaive || !t.Enabled || t.Naive==nil || t.Domain=="" || (t.Naive.Port!=0&&t.Naive.Port!=443) || t.Naive.Email=="" {
  return nil,errors.New("existing enabled HTTPS front on port 443 required")
 }
 if t.Naive.DecoyURL==""{t.Naive.DecoyURL=existingDecoy(string(current))}
 if t.Naive.DecoyURL==""||next.ValidateImported()!=nil{return nil,errors.New("existing front decoy cannot be recovered or validated")}
 before,e:=buildNaiveForConfig(t,&next)
 if e!=nil{return nil,errors.New("existing front cannot be rendered")}
 before=preserveLockedAuth(string(current),before)
 if before!=string(current){return nil,errors.New("installed Caddyfile differs from managed legacy configuration; retained")}
 next.SharedSubscriptionFront=tag
 if next.Validate()!=nil{return nil,errors.New("front is not the first legacy subscription authority")}
 after,e:=buildNaiveForConfig(t,&next)
 if e!=nil{return nil,errors.New("shared route is incompatible with installed front")}
 after=preserveLockedAuth(string(current),after)
 if strings.Count(before,subscriptionRouteLines())!=1 || after!=strings.Replace(before,subscriptionRouteLines(),sharedSubscriptionRouteLines(),1){
  return nil,errors.New("candidate alters unrelated front configuration")
 }
 return []byte(after),nil
}


// VerifyActiveSharedSubscriptionFront checks the existing bytes against the
// normal activated generator while preserving only its known locked auth.
func VerifyActiveSharedSubscriptionFront(cfg *config.Config,tag string,current []byte)error{
 if cfg==nil||cfg.SharedSubscriptionFront!=tag||cfg.SubscriptionV2||cfg.Warp.Enabled||cfg.ValidateSubscriptionTokens()!=nil{return errors.New("shared front authority unavailable")}
 raw,e:=json.Marshal(cfg);if e!=nil{return e}
 var c config.Config
 if e=json.Unmarshal(raw,&c);e!=nil{return e}
 t:=c.GetTunnel(tag)
 if t==nil||t.Transport!=config.TransportNaive||!t.Enabled||t.Naive==nil||t.Domain==""||(t.Naive.Port!=0&&t.Naive.Port!=443){return errors.New("existing TLS front required")}
 if t.Naive.DecoyURL==""{t.Naive.DecoyURL=existingDecoy(string(current))}
 if t.Naive.DecoyURL==""||c.ValidateImported()!=nil{return errors.New("existing shared front config invalid")}
 expected,e:=buildNaiveForConfig(t,&c)
 if e!=nil||preserveLockedAuth(string(current),expected)!=string(current){return errors.New("active shared front bytes differ from generator")}
 return nil
}
