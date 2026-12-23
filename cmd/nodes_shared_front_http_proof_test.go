package cmd

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "net/http/httputil"
 "net/url"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)
func TestSharedQuotaFrontHTTPRuntimeProof(t *testing.T){
 const token="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
 const unknown="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
 const legacy="cccccccccccccccccccccccccccccccc"
 body:=[]byte(`{"version":1,"name":"fixture","items":[]}`)
 handler:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Cache-Control","no-store")
  w.Header().Set("X-Content-Type-Options","nosniff")
  switch r.URL.Path{
  case "/sub/"+token+".json","/sub/"+token+".windows.json":
   _,_=w.Write(body)
  default:http.NotFound(w,r)
  }
 })
 backend:=httptest.NewServer(handler);defer backend.Close()
 target,e:=url.Parse(backend.URL);if e!=nil{t.Fatal(e)}
 proxy:=httputil.NewSingleHostReverseProxy(target)
 front:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path=="/sub/"+legacy+".json"{w.Header().Set("Cache-Control","no-store");_,_=w.Write(body);return}
  proxy.ServeHTTP(w,r)
 }));defer front.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 pub:=front.Client()
 for _,suffix:=range []string{".json",".windows.json"}{
  a,e:=readSharedFrontResponse(ctx,backend.Client(),backend.URL,token,suffix);if e!=nil{t.Fatal(e)}
  b,e:=readSharedFrontResponse(ctx,pub,front.URL,token,suffix);if e!=nil{t.Fatal(e)}
  if e=verifySharedFrontProxyResponse(a,b,true,false);e!=nil{t.Fatal(e)}
  b.body=[]byte("stale fixture");if e=verifySharedFrontProxyResponse(a,b,true,false);e==nil{t.Fatal("mismatched feed accepted")}
 }
 a,e:=readSharedFrontResponse(ctx,backend.Client(),backend.URL,unknown,".json");if e!=nil{t.Fatal(e)}
 b,e:=readSharedFrontResponse(ctx,pub,front.URL,unknown,".json");if e!=nil{t.Fatal(e)}
 if e=verifySharedFrontProxyResponse(a,b,false,false);e!=nil{t.Fatal(e)}
 b.nosniff=false;if e=verifySharedFrontProxyResponse(a,b,false,false);e==nil{t.Fatal("unproved unknown route accepted")}
 legacyResponse,e:=readSharedFrontResponse(ctx,pub,front.URL,legacy,".json");if e!=nil{t.Fatal(e)}
 if e=verifySharedFrontStaticResponse(legacyResponse,body);e!=nil{t.Fatal(e)}
 if e=verifySharedFrontStaticResponse(legacyResponse,[]byte("other"));e==nil{t.Fatal("changed legacy resource accepted")}
 if _,e=readSharedFrontResponse(ctx,http.DefaultClient,front.URL,token,".json");e==nil{t.Fatal("untrusted fixture certificate accepted")}
 // Time-derived status field may differ by one second, but quota, account
 // identity, revision and expiry cannot differ.
 now:=time.Now().UTC().Truncate(time.Second)
 status:=sharedquota.Status{Version:1,Account:"fixture",Used:100,Generated:now.Add(-time.Second).Format(time.RFC3339)}
 a=sharedFrontResponse{status:200,noStore:true,nosniff:true}
 a.body,_=json.Marshal(status)
 status.Generated=now.Format(time.RFC3339)
 b=a;b.body,_=json.Marshal(status)
 if e=verifySharedFrontProxyResponse(a,b,true,true);e!=nil{t.Fatal(e)}
 status.Used++;b.body,_=json.Marshal(status)
 if e=verifySharedFrontProxyResponse(a,b,true,true);e==nil{t.Fatal("quota drift accepted")}
}
