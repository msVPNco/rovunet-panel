package cmd

import (
 "bytes"
 "context"
 "crypto/tls"
 "errors"
 "io"
 "net"
 "net/http"
 "os"
 "path/filepath"
 "reflect"
 "sort"
 "strings"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/msVPNco/rovunet-panel/internal/transport"
)

var sharedFrontProbeSuffixes=[]string{".json",".windows.json",".status.json",".windows.status.json"}
const sharedFrontProbeLimit=16<<20

type sharedFrontResponse struct{
 status int
 body []byte
 noStore,nosniff bool
}
func readSharedFrontResponse(ctx context.Context,client *http.Client,base,token,suffix string)(sharedFrontResponse,error){
 var result sharedFrontResponse
 if !federation.ID(token){return result,errors.New("invalid probe identity")}
 allowed:=suffix==".trust.json"
 for _,v:=range sharedFrontProbeSuffixes{allowed=allowed||suffix==v}
 if !allowed{return result,errors.New("invalid probe resource")}
 req,e:=http.NewRequestWithContext(ctx,http.MethodGet,base+"/sub/"+token+suffix,nil)
 if e!=nil{return result,errors.New("invalid subscription probe request")}
 response,e:=client.Do(req)
 if e!=nil{return result,errors.New("subscription HTTPS or loopback probe failed")}
 defer response.Body.Close()
 result.status=response.StatusCode
 result.body,e=io.ReadAll(io.LimitReader(response.Body,sharedFrontProbeLimit+1))
 if e!=nil||len(result.body)>sharedFrontProbeLimit{return sharedFrontResponse{},errors.New("subscription probe response unavailable or too large")}
 for _,v:=range response.Header.Values("Cache-Control"){for _,directive:=range strings.Split(v,","){if strings.TrimSpace(directive)=="no-store"{result.noStore=true}}}
 result.nosniff=response.Header.Get("X-Content-Type-Options")=="nosniff"
 return result,nil
}
func verifySharedFrontStaticResponse(response sharedFrontResponse,expected []byte)error{
 if response.status!=http.StatusOK||!response.noStore||!bytes.Equal(response.body,expected){return errors.New("legacy subscription resource differs after front change")}
 return nil
}
func verifySharedFrontProxyResponse(local,public sharedFrontResponse,known,status bool)error{
 want:=http.StatusNotFound;if known{want=http.StatusOK}
 if local.status!=want||public.status!=want||!local.noStore||!public.noStore||!local.nosniff||!public.nosniff{
  return errors.New("public coordinator resource does not match the private authority")
 }
 if known&&status{
  var a,b sharedquota.Status
  if sharedquota.Strict(local.body,&a)!=nil||sharedquota.Strict(public.body,&b)!=nil{return errors.New("coordinator status contract differs")}
  x,ex:=time.Parse(time.RFC3339,a.Generated);y,ey:=time.Parse(time.RFC3339,b.Generated)
  now:=time.Now()
  if ex!=nil||ey!=nil||x.After(now.Add(time.Second))||y.Before(x)||now.Sub(x)>30*time.Second{return errors.New("coordinator status timestamps not current")}
  a.Generated="";b.Generated=""
  if !reflect.DeepEqual(a,b){return errors.New("coordinator status authority differs")}
 }else if !bytes.Equal(local.body,public.body){return errors.New("coordinator feed differs")}
 return nil
}
func sharedFrontProbeClients(domain string)(*http.Client,*http.Client,func()){
 d:=&net.Dialer{Timeout:5*time.Second}
 frontend:=&http.Transport{TLSClientConfig:&tls.Config{ServerName:domain,MinVersion:tls.VersionTLS12},DialContext:func(ctx context.Context,network,_ string)(net.Conn,error){return d.DialContext(ctx,network,"127.0.0.1:443")}}
 backend:=&http.Transport{DialContext:func(ctx context.Context,network,_ string)(net.Conn,error){return d.DialContext(ctx,network,coordinatorListen)}}
 noRedirect:=func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}
 a:=&http.Client{Transport:frontend,Timeout:12*time.Second,CheckRedirect:noRedirect}
 b:=&http.Client{Transport:backend,Timeout:12*time.Second,CheckRedirect:noRedirect}
 return a,b,func(){frontend.CloseIdleConnections();backend.CloseIdleConnections()}
}
type sharedFrontHTTPProof struct{LegacyResources,CoordinatorResources int; KnownCoordinator bool; LegacySamples []string}

// Verify one available legacy resource of each supported suffix against the
// local static authority, and all four resources of a real coordinator-only
// account (or an unused token if no such account exists). No token, response
// body or URL is returned or logged. A missing legacy sample or unknown
// coordinator sample is not represented as a successful account migration.
func verifySharedFrontHTTP(ctx context.Context,cfg *config.Config,dir,domain string,activated bool,samples []string)(sharedFrontHTTPProof,error){
 var proof sharedFrontHTTPProof
 if cfg==nil||domain==""||dir!=managerRoot{return proof,errors.New("canonical installed subscription authority required")}
 public,local,closeClients:=sharedFrontProbeClients(domain);defer closeClients()
 c,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
 base:="https://"+domain
 tokens:=map[string]bool{}
 for _,u:=range cfg.Users{if federation.ID(u.SubToken){tokens[u.SubToken]=true}}
 for _,u:=range cfg.Archived{if federation.ID(u.SubToken){tokens[u.SubToken]=true}}
 if samples==nil{
  samples=make([]string,0,5)
  ordered:=make([]string,0,len(tokens));for token:=range tokens{ordered=append(ordered,token)};sort.Strings(ordered)
  for _,suffix:=range append(append([]string{},sharedFrontProbeSuffixes...),".trust.json"){
   for _,token:=range ordered{
    path:=filepath.Join(transport.SubscriptionDir,"sub",token+suffix)
    if _,e:=os.Lstat(path);os.IsNotExist(e){continue}else if e!=nil{return proof,errors.New("legacy resource unavailable")}
    samples=append(samples,token+suffix);break
   }
  }
 }
 if len(samples)==0&&len(tokens)!=0{return proof,errors.New("existing legacy accounts have no published sample; refresh before activation")}
 if len(samples)>5{return proof,errors.New("too many legacy sample types")}
 proof.LegacySamples=append(make([]string,0,len(samples)),samples...)
 for _,name:=range samples{
  if len(name)<=32||!tokens[name[:32]]{return proof,errors.New("legacy sample owner changed")}
  token,suffix:=name[:32],name[32:]
  // Check suffix before accessing filesystem (recovery journal is private,
  // but no malformed resource may become a filesystem path).
  allowed:=suffix==".trust.json"
  for _,v:=range sharedFrontProbeSuffixes{allowed=allowed||suffix==v}
  if !allowed{return proof,errors.New("invalid legacy sample resource")}
  expected,e:=readSharedFrontFile(filepath.Join(transport.SubscriptionDir,"sub",name),0644,sharedFrontProbeLimit);if e!=nil{return proof,errors.New("required legacy sample missing or unsafe")}
  actual,e:=readSharedFrontResponse(c,public,base,token,suffix);if e!=nil{return proof,e}
  if e=verifySharedFrontStaticResponse(actual,expected);e!=nil{return proof,e}
  proof.LegacyResources++
 }
 if !activated{return proof,nil}
 l,_,e:=loadManager(dir);if e!=nil{return proof,errors.New("coordinator ledger unavailable")}
 token:=""
 for _,a:=range l.Accounts{
  if federation.ID(a.Token)&&!tokens[a.Token]&&!a.Revoked&&a.Expires>time.Now().Unix(){token=a.Token;proof.KnownCoordinator=true;break}
 }
 if token==""{
  token=config.NewSubToken()
  if tokens[token]{return proof,errors.New("probe token collision")}
  for _,a:=range l.Accounts{if a.Token==token{return proof,errors.New("probe token collision")}}
 }
 for _,suffix:=range sharedFrontProbeSuffixes{
  if _,e=os.Lstat(filepath.Join(transport.SubscriptionDir,"sub",token+suffix));!os.IsNotExist(e){return proof,errors.New("coordinator probe token has a static collision")}
  direct,e:=readSharedFrontResponse(c,local,"http://"+coordinatorListen,token,suffix);if e!=nil{return proof,e}
  routed,e:=readSharedFrontResponse(c,public,base,token,suffix);if e!=nil{return proof,e}
  if e=verifySharedFrontProxyResponse(direct,routed,proof.KnownCoordinator,strings.Contains(suffix,".status."));e!=nil{return proof,e}
  proof.CoordinatorResources++
 }
 return proof,nil
}
