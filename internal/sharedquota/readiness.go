package sharedquota

import (
 "crypto/ed25519"
 "errors"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/federation"
)

// Readiness requests can only check the current node. Unlike a grant they
// have no account, quota or mutation action.
type ReadyRequest struct {
 Version int `json:"version"`
 Kind string `json:"kind"`
 Nonce string `json:"nonce"`
 Issued int64 `json:"issued"`
 Controller string `json:"controller"`
 Node string `json:"node"`
}
type ReadyReport struct {
 Version int `json:"version"`
 Kind string `json:"kind"`
 Nonce string `json:"nonce"`
 Controller string `json:"controller"`
 Node string `json:"node"`
 Ready bool `json:"ready"`
}
func VerifyReadyRequest(raw []byte,pub ed25519.PublicKey,node string,now time.Time)(ReadyRequest,error){
 var q ReadyRequest
 if e:=Verify(raw,pub,&q);e!=nil{return ReadyRequest{},e}
 if q.Version!=1||q.Kind!="readiness"||!federation.ID(q.Nonce)||!federation.ID(node)||q.Node!=node||q.Controller!=BindingID(pub)||q.Issued<now.Add(-2*time.Minute).Unix()||q.Issued>now.Add(time.Minute).Unix(){
  return ReadyRequest{},errors.New("invalid or stale readiness request")
 }
 return q,nil
}
func VerifyReadyReport(raw []byte,pub ed25519.PublicKey,q ReadyRequest)error{
 var r ReadyReport
 if e:=Verify(raw,pub,&r);e!=nil{return e}
 if r.Version!=1||r.Kind!="readiness"||r.Nonce!=q.Nonce||r.Controller!=q.Controller||r.Node!=q.Node||!r.Ready{
  return errors.New("node readiness not proven")
 }
 return nil
}

// Reply only after established configuration, accounting and service checks
// succeed. Failed checks never produce a signed success receipt.
func ReadyReply(q ReadyRequest,key ed25519.PrivateKey,check func()error)([]byte,error){
 if check==nil{return nil,errors.New("readiness check unavailable")}
 if e:=check();e!=nil{return nil,errors.New("strict node readiness check failed")}
 return Sign(ReadyReport{Version:1,Kind:"readiness",Nonce:q.Nonce,Controller:q.Controller,Node:q.Node,Ready:true},key)
}
