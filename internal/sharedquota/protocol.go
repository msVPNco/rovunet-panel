// Package sharedquota implements a single-writer coordinator and durable
// per-node escrow grants. Nodes enforce the grant locally, even while offline.
package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/geocountry"
)
const GiB int64 = 1<<30
const MaxGB int64 = 1000000
const MaxWire = 8*1024*1024
const MaxState = 64*1024*1024
func ID() string { var b [16]byte; if _,e:=rand.Read(b[:]);e!=nil{panic(e)};return hex.EncodeToString(b[:]) }
func BindingID(pub []byte)string{h:=sha256.Sum256(pub);return hex.EncodeToString(h[:16])}
func Derived(s string) string {h:=sha256.Sum256([]byte("rovunet-federation-v1/"+s));return hex.EncodeToString(h[:16])}
type Grant struct {
 ID string `json:"id"`
 Controller string `json:"controller"`
 Node string `json:"node"`
 Account string `json:"account"`
 Period string `json:"period"`
 GB int64 `json:"gb"`
 Expires int64 `json:"expires"`
}
func (g Grant) Validate()error{
 for _,s:=range []string{g.ID,g.Controller,g.Node,g.Account,g.Period}{if !federation.ID(s){return errors.New("invalid grant identity")}}
 if g.GB<1||g.GB>MaxGB||g.Expires<=0{return errors.New("invalid grant capacity or expiry")}
 return nil
}
type Request struct {
 Version int `json:"version"`
 Action string `json:"action"`
 Nonce string `json:"nonce"`
 Issued int64 `json:"issued"`
 Grant Grant `json:"grant"`
}
type Report struct {
 Version int `json:"version"`
 Nonce string `json:"nonce"`
 Grant Grant `json:"grant"`
 Phase string `json:"phase"`
 Confirmed int64 `json:"confirmed"`
 Pending int64 `json:"pending"`
 Country string `json:"country"`
 Android *federation.Feed `json:"android,omitempty"`
 Windows *federation.Feed `json:"windows,omitempty"`
}
type envelope struct{Payload []byte `json:"payload"`; Signature []byte `json:"signature"`}
func Strict(b []byte,v any)error{
 d:=json.NewDecoder(bytes.NewReader(b));d.DisallowUnknownFields()
 if e:=d.Decode(v);e!=nil{return errors.New("invalid JSON document")}
 if d.Decode(new(any))!=io.EOF{return errors.New("trailing data")}
 return nil
}
func Sign(v any,key ed25519.PrivateKey)([]byte,error){
 if len(key)!=ed25519.PrivateKeySize{return nil,errors.New("invalid signing key")}
 b,e:=json.Marshal(v);if e!=nil{return nil,e}
 out,e:=json.Marshal(envelope{b,ed25519.Sign(key,b)});if len(out)>MaxWire{return nil,errors.New("signed document exceeds limit")};return out,e
}
func Verify(b []byte,pub ed25519.PublicKey,out any)error{
 var env envelope
 if len(b)>MaxWire||len(pub)!=ed25519.PublicKeySize||Strict(b,&env)!=nil||!ed25519.Verify(pub,env.Payload,env.Signature){return errors.New("invalid signed envelope")}
 return Strict(env.Payload,out)
}
func VerifyRequest(b []byte,pub ed25519.PublicKey,node string,now time.Time)(Request,error){
 var r Request
 if e:=Verify(b,pub,&r);e!=nil{return r,e}
 if e:=validateRequestScope(r,BindingID(pub),node,now);e!=nil{return Request{},e}
 return r,nil
}
func validateRequestScope(r Request,controller,node string,now time.Time)error{
 if r.Version!=1||r.Grant.Validate()!=nil||r.Grant.Controller!=controller||r.Grant.Node!=node||!federation.ID(r.Nonce)||r.Issued<now.Add(-2*time.Minute).Unix()||r.Issued>now.Add(time.Minute).Unix(){return errors.New("invalid or stale request scope")}
 switch r.Action {case "open","inspect","close":default:return errors.New("invalid action")}
 // Expired grants can be inspected or closed; never provision them again.
 if r.Action=="open"&&r.Grant.Expires<=now.Unix(){return errors.New("grant expired")}
 return nil
}
func ValidateReport(r Report,q Request)error{
 if r.Version!=1||r.Nonce!=q.Nonce||r.Grant!=q.Grant||r.Grant.Validate()!=nil||r.Confirmed<0||r.Pending<0||r.Confirmed>r.Grant.GB*GiB||r.Pending>r.Grant.GB*GiB-r.Confirmed{return errors.New("invalid receipt identity or amount")}
 if r.Country!=""&&!geocountry.Valid(r.Country){return errors.New("invalid country")}
 if r.Phase!="active"&&r.Phase!="closed"{return errors.New("invalid receipt phase")}
 if q.Action=="close"&&r.Phase!="closed"{return errors.New("closure not acknowledged")}
 if r.Phase=="closed"&&(r.Android!=nil||r.Windows!=nil){return errors.New("closed grant contains credentials")}
 for _,f:=range []*federation.Feed{r.Android,r.Windows}{
  if f!=nil{b,e:=json.Marshal(f);if e!=nil{return e};if _,e=federation.DecodeFeed(b);e!=nil{return fmt.Errorf("invalid feed: %w",e)}}
 }
 return nil
}
func ChargedGB(r Report)int64{return (r.Confirmed+r.Pending+GiB-1)/GiB}
