package sharedquota

import(
 "crypto/ed25519"
 "crypto/rand"
 "errors"
 "testing"
 "time"
)
func TestSharedQuotaReadinessBinding(t *testing.T){
 pub,key,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 nodePub,nodeKey,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 otherPub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 now:=time.Now();q:=ReadyRequest{Version:1,Kind:"readiness",Nonce:ID(),Issued:now.Unix(),Controller:BindingID(pub),Node:ID()}
 raw,e:=Sign(q,key);if e!=nil{t.Fatal(e)}
 if _,e=VerifyReadyRequest(raw,pub,q.Node,now);e!=nil{t.Fatal(e)}
 if _,e=VerifyReadyRequest(raw,otherPub,q.Node,now);e==nil{t.Fatal("untrusted coordinator")}
 if _,e=VerifyReadyRequest(raw,pub,ID(),now);e==nil{t.Fatal("wrong node")}
 if _,e=VerifyReadyRequest(raw,pub,q.Node,now.Add(3*time.Minute));e==nil{t.Fatal("stale challenge")}
 if _,e=VerifyRequest(raw,pub,q.Node,now);e==nil{t.Fatal("readiness interpreted as grant")}
 if b,e:=ReadyReply(q,nodeKey,func()error{return errors.New("service down")});e==nil||len(b)!=0{t.Fatal("unready node signed success")}
 b,e:=ReadyReply(q,nodeKey,func()error{return nil});if e!=nil{t.Fatal(e)}
 if e=VerifyReadyReport(b,nodePub,q);e!=nil{t.Fatal(e)}
 if e=VerifyReadyReport(b,otherPub,q);e==nil{t.Fatal("wrong node signature")}
 next:=q;next.Nonce=ID()
 if e=VerifyReadyReport(b,nodePub,next);e==nil{t.Fatal("replayed receipt")}
}
