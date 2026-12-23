package transport

import (
 "errors"
 "fmt"
 "strings"

 "github.com/msVPNco/rovunet-panel/internal/config"
)

// Preserve the exact /sub/<token> URL and the existing static authority.
// Only externally valid four coordinator resources lacking a static file
// reach the fixed private loopback. No failure of the coordinator falls back
// to the decoy or a stale static file. Legacy trust files are never proxied.
func sharedSubscriptionRouteLines()string{
 return fmt.Sprintf(`    @rovunet_legacy_sub {
        path_regexp ^/sub/[0-9a-f]{32}((\.windows)?(\.status)?|\.trust)\.json$
        expression `+"\x60{http.request.uri.query} == ''\x60"+`
        file {
            root %s
            try_files {http.request.uri.path}
        }
    }
    header @rovunet_legacy_sub Cache-Control "no-store"
    root @rovunet_legacy_sub %s
    file_server @rovunet_legacy_sub
    @rovunet_shared_sub {
        path_regexp ^/sub/[0-9a-f]{32}(\.windows)?(\.status)?\.json$
        expression `+"\x60{http.request.uri.query} == ''\x60"+`
        method GET
    }
    header @rovunet_shared_sub Cache-Control "no-store"
    reverse_proxy @rovunet_shared_sub 127.0.0.1:17895
    @rovunet_invalid_sub path /sub /sub/*
    header @rovunet_invalid_sub Cache-Control "no-store"
    respond @rovunet_invalid_sub 404
`,SubscriptionDir,SubscriptionDir)
}
func withSharedSubscriptionRoute(body string,t *config.TunnelConfig,cfg *config.Config)(string,error){
 if cfg==nil||t==nil||!t.Enabled||t.Naive==nil||t.Domain==""||cfg.SharedSubscriptionFront!=t.Tag{return "",errors.New("explicit enabled TLS front required")}
 // This is the existing first subscription host, not a new hostname or
 // listener. Other fronts and the disabled-by-default generator are unchanged.
 for _,candidate:=range cfg.Tunnels{
  if candidate.Transport==config.TransportNaive&&candidate.Enabled&&candidate.Domain!=""{
   if candidate.Tag!=t.Tag{return "",errors.New("shared front must match existing subscription authority")}
   break
  }
 }
 for _,route:=range vlessRoutes(cfg,t.Tag){
  if route.Path=="/sub"||strings.HasPrefix(route.Path,"/sub/"){return "",errors.New("existing tunnel overlaps subscription route")}
 }
 previous:=subscriptionRouteLines()
 if strings.Count(body,previous)!=1{return "",errors.New("unexpected legacy subscription route; retained")}
 return strings.Replace(body,previous,sharedSubscriptionRouteLines(),1),nil
}
