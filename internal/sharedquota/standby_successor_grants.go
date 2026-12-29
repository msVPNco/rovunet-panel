//go:build linux

package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "time"
)

const nodeEpochGrantMagic = "RVNODEG1\n"
const nodeEpochGrantPurpose = "rovunet/node-successor-grant/v1"
const NodeSuccessorGrantHighwaterName = "authority-successor-grants.v1"
const maxNodeEpochGrant = 32768

type grantPermit struct {
 Grant Grant `json:"grant"`
 Action string `json:"action"`
 NotAfter int64 `json:"not_after"`
}
type permitSibling struct {
 Hash string `json:"hash"`
 Left bool `json:"left"`
}
func permitLeaf(p grantPermit)string{
 b,_:=json.Marshal(p)
 return standbyDigest(append([]byte{0},b...))
}
func permitPair(left,right string)string{
 a,_:=hex.DecodeString(left);b,_:=hex.DecodeString(right)
 return standbyDigest(append(append([]byte{1},a...),b...))
}
// Only already committed reservations may be opened; an expired/revoked
// account must first commit its closing transition. Closed grants never
// receive another permit. The live writer also requires fresh node health.
func permittedGrant(l *Ledger,a *Account,g *Allocation)(grantPermit,bool){
 p:=grantPermit{Grant:g.Grant}
 switch g.State{
 case "closing":p.Action="close"
 case "pending","active":
  n:=l.Node(g.Grant.Node)
  if a.Revoked||n==nil||n.Retired||n.Health!="ready"||n.HealthAt<=0{return p,false}
  p.Action="open";if g.State=="active"{p.Action="inspect"}
  p.NotAfter=n.HealthAt+int64(NodeHealthTTL/time.Second)
  if p.NotAfter>a.Expires{p.NotAfter=a.Expires}
  if p.NotAfter>g.Grant.Expires{p.NotAfter=g.Grant.Expires}
  if p.NotAfter<=0{return p,false}
 default:return p,false
 }
 return p,true
}
func ledgerPermits(l *Ledger)[]grantPermit{
 var ps []grantPermit
 for i:=range l.Accounts{
  a:=&l.Accounts[i]
  for k:=range a.Grants{if p,ok:=permittedGrant(l,a,&a.Grants[k]);ok{ps=append(ps,p)}}
 }
 return ps
}
func permitTree(l *Ledger,want *grantPermit)(string,[]permitSibling,bool){
 ps:=ledgerPermits(l)
 if len(ps)==0{return standbyDigest([]byte{2}),nil,false}
 leaves:=make([]string,len(ps));idx:=-1
 for i,p:=range ps{leaves[i]=permitLeaf(p);if want!=nil&&p==*want{idx=i}}
 found:=idx>=0
 var path []permitSibling
 for len(leaves)>1{
  if found{
   other:=idx^1;if other>=len(leaves){other=idx}
   path=append(path,permitSibling{Hash:leaves[other],Left:other<idx});idx/=2
  }
  next:=make([]string,0,(len(leaves)+1)/2)
  for i:=0;i<len(leaves);i+=2{
   r:=i+1;if r==len(leaves){r=i}
   next=append(next,permitPair(leaves[i],leaves[r]))
  }
  leaves=next
 }
 return leaves[0],path,found
}
func permitRoot(l *Ledger)string{r,_,_:=permitTree(l,nil);return r}
func verifyPermit(root string,p grantPermit,path []permitSibling)bool{
 if len(path)>32||!standbyPosition(2,root){return false}
 hash:=permitLeaf(p)
 for _,s:=range path{
  if !standbyPosition(2,s.Hash){return false}
  if s.Left{hash=permitPair(s.Hash,hash)}else{hash=permitPair(hash,s.Hash)}
 }
 return hash==root
}
type nodeEpochGrant struct {
 Purpose string `json:"purpose"`
 Binding successorEpochBinding `json:"binding"`
 Request Request `json:"request"`
 ACK []byte `json:"checkpoint_ack"`
 Proof []permitSibling `json:"grant_proof"`
 NotAfter int64 `json:"permit_not_after"`
}
func IsNodeEpochGrantRequest(raw []byte)bool{return bytes.HasPrefix(raw,[]byte(nodeEpochGrantMagic))}
func (e *SuccessorEpoch) openGrantACK(raw []byte)(successorEpochACKBody,error){
 var b successorEpochACKBody
 if !verifySuccessorCanonicalSigned(raw,e.ack,4096,&b){return b,errors.New("invalid grant checkpoint ACK")}
 return e.verifiedACK(raw,b.Sequence,b.Previous,b.Digest,b.LedgerSHA)
}
func (e *SuccessorEpoch) verifyEpochGrant(raw []byte,node string,now time.Time)(nodeEpochGrant,successorEpochACKBody,error){
 var p nodeEpochGrant
 var zero successorEpochACKBody
 if !e.nodeAllowed(node,false)||!IsNodeEpochGrantRequest(raw)||len(raw)>maxNodeEpochGrant||
  !verifySuccessorCanonicalSigned(raw[len(nodeEpochGrantMagic):],e.certificate.Successor,maxNodeEpochGrant,&p)||
  p.Purpose!=nodeEpochGrantPurpose||p.Binding!=e.binding||validateRequestScope(p.Request,e.binding.Controller,node,now)!=nil||
  (p.Request.Action!="close"&&!e.nodeAllowed(node,true)){return p,zero,errors.New("invalid successor grant command")}
 ack,err:=e.openGrantACK(p.ACK)
 if err!=nil||p.Request.Action=="close"&&p.NotAfter!=0||p.Request.Action!="close"&&(p.NotAfter<=0||now.Unix()>p.NotAfter)||!verifyPermit(ack.PermitRoot,grantPermit{Grant:p.Request.Grant,Action:p.Request.Action,NotAfter:p.NotAfter},p.Proof){return p,zero,errors.New("grant action not authorized by independently acknowledged checkpoint")}
 return p,ack,nil
}

// Authorize a command ONLY from a committed, activated journal head, and
// require the action and all grant fields to match the durable ledger.
// The coordinator must hold its write.lock across commit/authorize/send.
func (j SuccessorEpochJournal) AuthorizeNodeRequest(dir string,q Request,now time.Time)([]byte,error){
 if !j.valid(){return nil,errors.New("invalid successor journal identity")}
 f,err:=lockStandbyStore(dir);if err!=nil{return nil,err};defer f.Close()
 if err=j.requireActivated(f);err!=nil{return nil,err}
 h,l,ack,err:=j.readHead(f);if err!=nil{return nil,err}
 if r,_,err:=j.readPending(f);err!=nil||r!=nil{return nil,errors.New("successor journal recovery required")}
 if h.Sequence==j.Epoch.binding.GenesisSequence{return nil,errors.New("first epoch mutation must have independent ACK")}
 if err=validateRequestScope(q,j.Epoch.binding.Controller,q.Grant.Node,now);err!=nil{return nil,err}
 a:=l.Account(q.Grant.Account);if a==nil{return nil,errors.New("grant account missing")}
 g:=a.Allocation(q.Grant.ID);n:=l.Node(q.Grant.Node)
 if g==nil||g.Grant!=q.Grant||n==nil||q.Action!="close"&&(a.Revoked||a.Expires<=now.Unix()||!n.Ready(now)){return nil,errors.New("grant or readiness differs from committed ledger")}
 permit,ok:=permittedGrant(l,a,g)
 if !ok||permit.Action!=q.Action{return nil,errors.New("grant action differs from durable permit")}
 root,path,found:=permitTree(l,&permit)
 b,err:=j.Epoch.openGrantACK(ack)
 if err!=nil||!found||root!=b.PermitRoot{return nil,errors.New("grant action is not durably reserved")}
 p:=nodeEpochGrant{Purpose:nodeEpochGrantPurpose,Binding:j.Epoch.binding,Request:q,ACK:ack,Proof:path,NotAfter:permit.NotAfter}
 wire,err:=Sign(p,j.Signer)
 if err!=nil||len(wire)+len(nodeEpochGrantMagic)>maxNodeEpochGrant{return nil,errors.New("grant authorization frame too large")}
 raw:=append([]byte(nodeEpochGrantMagic),wire...)
 if _,_,err=j.Epoch.verifyEpochGrant(raw,q.Grant.Node,now);err!=nil{return nil,err}
 if err=f.Sync();err!=nil{return nil,err}
 return raw,nil
}

// Node executor authenticates the exact logical controller, epoch,
// independent ACK and grant inclusion proof before any adapter side effect.
// Retain a signed checkpoint highwater before effects so reordered older
// authorizations cannot execute, and retry the same position idempotently.
func ExecuteNodeSuccessorGrant(dir string,raw []byte,old ed25519.PublicKey,node string,key ed25519.PrivateKey,journal Journal,adapter Adapter,now time.Time)([]byte,error){
 if len(key)!=ed25519.PrivateKeySize{return nil,errors.New("node signing key unavailable")}
 f,err:=lockStandbyStore(dir);if err!=nil{return nil,err};defer f.Close()
 saved,err:=readStandbyFileLimit(f,NodeSuccessorActivationName,maxNodeEpochFrame);if err!=nil{return nil,errors.New("node activation required")}
 epoch,_,err:=openNodeEpochRequest(f,saved,old,node,key.Public().(ed25519.PublicKey),now,false);if err!=nil{return nil,err}
 p,ack,err:=epoch.verifyEpochGrant(raw,node,now);if err!=nil{return nil,err}
 prior,seq,err:=readNodeGrantHighwater(f,epoch)
 if err!=nil||ack.Sequence<seq||ack.Sequence==seq&&!bytes.Equal(prior,p.ACK){return nil,errors.New("stale, unavailable or conflicting node grant highwater")}
 if ack.Sequence>seq{
  if err=publishStandbyRaw(f,NodeSuccessorGrantHighwaterName,p.ACK,true);err!=nil{return nil,err}
 }else if err=f.Sync();err!=nil{return nil,err}
 r,err:=Execute(journal,adapter,p.Request,now);if err!=nil{return nil,err}
 return Sign(r,key)
}

func readNodeGrantHighwater(f *os.File,epoch *SuccessorEpoch)([]byte,uint64,error){
 raw,err:=readStandbyFileLimit(f,NodeSuccessorGrantHighwaterName,4096);if err!=nil{return nil,0,errors.New("node grant highwater unavailable")}
 if bytes.Equal(raw,epoch.genesisACK){return raw,epoch.binding.GenesisSequence,nil}
 ack,err:=epoch.openGrantACK(raw);if err!=nil{return nil,0,err}
 return raw,ack.Sequence,nil
}
