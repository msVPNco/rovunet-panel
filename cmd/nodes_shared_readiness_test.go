package cmd

import(
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "errors"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)
func TestSharedQuotaCoordinatorReadiness(t *testing.T){
 pub,key,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 nodePub,nodeKey,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 n:=sharedquota.Node{ID:sharedquota.ID(),PublicKey:nodePub}
 var prior []byte
 transport:=func(_ context.Context,n sharedquota.Node,raw []byte)([]byte,error){
  q,e:=sharedquota.VerifyReadyRequest(raw,pub,n.ID,time.Now());if e!=nil{return nil,e}
  prior,e=sharedquota.ReadyReply(q,nodeKey,func()error{return nil});return prior,e
 }
 if e=verifyNodeReadiness(context.Background(),n,key,transport);e!=nil{t.Fatal(e)}
 if e=verifyNodeReadiness(context.Background(),n,key,func(context.Context,sharedquota.Node,[]byte)([]byte,error){return prior,nil});e==nil{t.Fatal("old receipt accepted")}
 if e=verifyNodeReadiness(context.Background(),n,key,func(context.Context,sharedquota.Node,[]byte)([]byte,error){return nil,errors.New("offline")});e==nil{t.Fatal("offline node verified")}
}
