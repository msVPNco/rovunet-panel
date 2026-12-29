package sharedquota

import (
 "crypto/ed25519"
 "crypto/rand"
 "strings"
 "testing"
 "time"
)
func TestSharedQuotaSignedBinding(t *testing.T){
 pub,key,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 now:=time.Now();g:=Grant{ID:ID(),Controller:BindingID(pub),Node:strings.Repeat("a",32),Account:ID(),Period:ID(),GB:50,Expires:now.Add(time.Hour).Unix()}
 q:=Request{Version:1,Action:"open",Nonce:ID(),Issued:now.Unix(),Grant:g}
 raw,e:=Sign(q,key);if e!=nil{t.Fatal(e)}
 if _,e=VerifyRequest(raw,pub,g.Node,now);e!=nil{t.Fatal(e)}
 if _,e=VerifyRequest(raw,pub,strings.Repeat("b",32),now);e==nil{t.Fatal("accepted wrong node")}
 if _,e=VerifyRequest(raw,pub,g.Node,now.Add(3*time.Minute));e==nil{t.Fatal("accepted stale request")}
 raw[len(raw)/2]^=1;if _,e=VerifyRequest(raw,pub,g.Node,now);e==nil{t.Fatal("accepted modified request")}
 r:=Report{Version:1,Nonce:q.Nonce,Grant:g,Phase:"active",Confirmed:49*GiB,Pending:2*GiB}
 if ValidateReport(r,q)==nil{t.Fatal("accepted over-budget report")}
 r.Confirmed=1;r.Pending=1;if ValidateReport(r,q)!=nil||ChargedGB(r)!=1{t.Fatal("invalid conservative rounding")}
}
type memJournal map[string]NodeRecord
func (j memJournal)Load(id string)(*NodeRecord,error){v,ok:=j[id];if !ok{return nil,nil};return &v,nil}
func (j memJournal)Save(r NodeRecord)error{j[r.Grant.ID]=r;return nil}
type noOpen struct{t *testing.T}
func (n noOpen)Provision(NodeRecord)error{n.t.Fatal("closed-before-open request provisioned");return nil}
func (n noOpen)Inspect(NodeRecord)(Report,error){n.t.Fatal("unexpected inspect");return Report{},nil}
func (n noOpen)Close(NodeRecord)(Report,error){n.t.Fatal("unknown grant should create tombstone");return Report{},nil}
func TestSharedQuotaCloseBeforeDelayedOpen(t *testing.T){
 now:=time.Now();g:=Grant{ID:ID(),Controller:ID(),Node:ID(),Account:ID(),Period:ID(),GB:10,Expires:now.Add(time.Hour).Unix()}
 q:=Request{Version:1,Action:"close",Nonce:ID(),Issued:now.Unix(),Grant:g}
 j:=memJournal{}
 r,e:=Execute(j,noOpen{t},q,now);if e!=nil||r.Phase!="closed"{t.Fatal("closure failed")}
 q.Action="open";q.Nonce=ID()
 r,e=Execute(j,noOpen{t},q,now);if e!=nil||r.Phase!="closed"{t.Fatal("delayed open reopened grant")}
}
