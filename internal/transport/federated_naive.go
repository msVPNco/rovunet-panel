package transport

import (
 "errors"
 "fmt"

 "github.com/msVPNco/rovunet-panel/internal/config"
)

// A dedicated federation front must never enable an unmetered CONNECT
// proxy. It forwards only the native metered WebSocket path and ordinary
// existing static subscription route. TLS is normal public Caddy TLS;
// nothing in this profile uses insecure_skip_verify or tls internal.
func buildNaiveForConfig(t *config.TunnelConfig,cfg *config.Config)(string,error){
 var native *config.TunnelConfig
 for i:=range cfg.Tunnels{
  candidate:=&cfg.Tunnels[i]
  if candidate.VLESS!=nil&&candidate.VLESS.Front==t.Tag&&candidate.VLESS.FederationPool!=nil{
   if native!=nil{return "",errors.New("multiple dedicated quota listeners for one front")}
   native=candidate
  }
 }
 var body string
 if native==nil{
  body=buildCaddyfile(t,cfg.Users,vlessRoutes(cfg,t.Tag))
 }else{
  n:=t.Naive
  binding:=config.CanonicalFederationPool(cfg.Path(),cfg.ServerID)
  if n==nil||!t.Enabled||!native.Enabled||native.Domain!=t.Domain||n.Port!=443||n.User!=""||n.Password!=""||cfg.Warp.Enabled||*native.VLESS.FederationPool!=binding||
   native.VLESS.TLS||native.VLESS.CDN||len(vlessRoutes(cfg,t.Tag))!=1||n.Email==""||n.DecoyURL==""{
   return "",errors.New("dedicated native TLS-front configuration mismatch")
  }
  if e:=cfg.ValidateImported();e!=nil{return "",e}
  body=fmt.Sprintf(`{
 admin off
 log {
  output stdout
  level WARN
 }
 servers {
  protocols h1 h2
 }
}
%s:%d {
 tls %s
  route {
%s%s    reverse_proxy %s {
      header_up Host {upstream_hostport}
    }
 }
}
`,t.Domain,n.Port,n.Email,vlessRouteLines(vlessRoutes(cfg,t.Tag)),subscriptionRouteLines(),n.DecoyURL)
 }
 if cfg.SharedSubscriptionFront==t.Tag{
  if native!=nil||cfg.SubscriptionV2{return "",errors.New("shared subscription preview requires an ordinary legacy TLS front")}
  body,e:=withSharedSubscriptionRoute(body,t,cfg);if e!=nil{return "",e}
  return withDisabledV2Route(body),nil
 }
 if cfg.SubscriptionV2{
  // Dedicated pre-enrollment currently uses the existing static contract.
  // Never silently switch it to the independent V2 authority.
  if native!=nil{return "",errors.New("dedicated front cannot use an unreviewed subscription authority")}
  return withV2Route(body),nil
 }
 // The existing helper expects "  route {"; retain that stable token
 // in the dedicated rendering too so disabled V2 routes are explicit.
 return withDisabledV2Route(body),nil
}
