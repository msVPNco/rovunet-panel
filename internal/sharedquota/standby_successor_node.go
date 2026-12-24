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

 "filippo.io/age"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "golang.org/x/sys/unix"
)

// An activation receipt establishes node-local trust for the certified epoch,
// not permission to issue grants. Only epoch-specific readiness is enabled;
// the writer must still use its replicated mutation journal before effects.
const NodeSuccessorPinName = "authority-successor-pin.v1"
const NodeSuccessorActivationName = "authority-successor-activation.v1"
const nodeActivationMagic = "RVNODEA1\n"
const nodeEpochReadyMagic = "RVNODER1\n"
const nodeActivationReceiptPurpose = "rovunet/node-successor-activated/v1"
const nodeEpochReadyReceiptPurpose = "rovunet/node-successor-ready/v1"
const maxNodeEpochFrame = 16384

type nodeSuccessorPin struct {
 Version int `json:"version"`
 Node string `json:"node"`
 CertificateSHA string `json:"certificate_sha256"`
 Pins standbyPins `json:"pins"`
}
type nodeEpochRequest struct {
 Purpose string `json:"purpose"`
 Binding successorEpochBinding `json:"binding"`
 Node string `json:"node"`
 Nonce string `json:"nonce"`
 Issued int64 `json:"issued"`
 GenesisACK []byte `json:"genesis_ack"`
}
type nodeEpochReceipt struct {
 Purpose string `json:"purpose"`
 Binding successorEpochBinding `json:"binding"`
 Node string `json:"node"`
 Nonce string `json:"nonce"`
 Issued int64 `json:"issued"`
 RequestSHA string `json:"request_sha256"`
}
type NodeActivatedEvidence struct { Request, Receipt []byte }

func IsNodeActivationRequest(raw []byte) bool { return bytes.HasPrefix(raw, []byte(nodeActivationMagic)) }
func IsNodeEpochReadyRequest(raw []byte) bool { return bytes.HasPrefix(raw, []byte(nodeEpochReadyMagic)) }

func nodePreparedLocal(f *os.File, old ed25519.PublicKey, node string, pub ed25519.PublicKey, now time.Time) (HandoverProof, []byte, error) {
 var zero HandoverProof
 fence,e:=readStandbyFileLimit(f,NodeFenceName,maxNodeFenceWire)
 if e!=nil{return zero,nil,errors.New("durable prior node fence required")}
 prev,b,e:=verifyNodeFenceRequest(fence,old,node,now,false)
 if e!=nil{return zero,nil,e}
 if e=readNodeStandbyPin(f,node,b.Pins);e!=nil{return zero,nil,e}
 raw,e:=readStandbyFileLimit(f,NodeSuccessorPrepareName,maxNodePrepareWire)
 if e!=nil{return zero,nil,errors.New("durable prior node preparation required")}
 q,e:=verifyNodePrepareRequest(raw,prev.Proof,old,node,pub,now,false)
 if e!=nil{return zero,nil,e}
 return prev.Proof,q.Certificate,nil
}

// Explicit local ceremony (caller holds node write.lock). A remote successor
// cannot choose its own replica trust pins by supplying an ACK in a request.
func PinNodeSuccessorReplica(dir string, old ed25519.PublicKey, node string, pub ed25519.PublicKey, recipient *age.X25519Recipient, ack ed25519.PublicKey, now time.Time) error {
 f,e:=lockStandbyStore(dir);if e!=nil{return e};defer f.Close()
 proof,cert,e:=nodePreparedLocal(f,old,node,pub,now);if e!=nil{return e}
 _,pins,e:=successorGenesisPins(proof,old,cert,recipient,ack);if e!=nil{return e}
 raw,e:=json.Marshal(nodeSuccessorPin{Version:1,Node:node,CertificateSHA:standbyDigest(cert),Pins:pins});if e!=nil{return e}
 saved,e:=readStandbyFileLimit(f,NodeSuccessorPinName,4096)
 if e==nil{if !bytes.Equal(saved,raw){return errors.New("conflicting successor replica pin")};return f.Sync()}
 if !errors.Is(e,unix.ENOENT){return e}
 var st unix.Stat_t
 for _,name:=range []string{NodeSuccessorActivationName,NodeSuccessorGrantHighwaterName}{
  if e=unix.Fstatat(int(f.Fd()),name,&st,unix.AT_SYMLINK_NOFOLLOW);!errors.Is(e,unix.ENOENT){return errors.New("activation exists without replica pin")}
 }
 return publishStandbyRaw(f,NodeSuccessorPinName,raw,false)
}

func readNodeSuccessorPins(f *os.File,proof HandoverProof,old ed25519.PublicKey,cert []byte,node string)(*age.X25519Recipient,ed25519.PublicKey,error){
 raw,e:=readStandbyFileLimit(f,NodeSuccessorPinName,4096);if e!=nil{return nil,nil,errors.New("independent local successor replica pin unavailable")}
 var p nodeSuccessorPin
 if !standbyCanonical(raw,&p)||p.Version!=1||p.Node!=node||p.CertificateSHA!=standbyDigest(cert){return nil,nil,errors.New("invalid successor replica pin")}
 recipient,e:=age.ParseX25519Recipient(p.Pins.Recipient);if e!=nil{return nil,nil,e}
 ack,e:=hex.DecodeString(p.Pins.Standby);if e!=nil{return nil,nil,e}
 _,want,e:=successorGenesisPins(proof,old,cert,recipient,ed25519.PublicKey(ack))
 if e!=nil||want!=p.Pins{return nil,nil,errors.New("successor replica pin differs from certificate")}
 return recipient,ed25519.PublicKey(ack),nil
}

func (e *SuccessorEpoch) nodeAllowed(node string,ready bool)bool{
 if !e.valid()||!federation.ID(node){return false}
 for _,n:=range e.certificate.Roster{if n.ID==node{return !ready||!n.Retired}}
 return false
}
func (e *SuccessorEpoch) newNodeEpochRequest(node string,key ed25519.PrivateKey,now time.Time,ready bool)([]byte,error){
 if !e.nodeAllowed(node,ready)||len(key)!=ed25519.PrivateKeySize||!bytes.Equal(key.Public().(ed25519.PublicKey),e.certificate.Successor)||now.Unix()<=0{return nil,errors.New("invalid successor node challenge identity")}
 magic,purpose:=nodeActivationMagic,"rovunet/node-successor-activate/v1"
 if ready{magic,purpose=nodeEpochReadyMagic,"rovunet/node-successor-readiness/v1"}
 q:=nodeEpochRequest{Purpose:purpose,Binding:e.binding,Node:node,Nonce:ID(),Issued:now.Unix(),GenesisACK:e.genesisACK}
 raw,err:=Sign(q,key);if err!=nil||len(raw)+len(magic)>maxNodeEpochFrame{return nil,errors.New("invalid successor node challenge size")}
 return append([]byte(magic),raw...),nil
}
func (e *SuccessorEpoch) NewNodeActivationRequest(node string,key ed25519.PrivateKey,now time.Time)([]byte,error){
 return e.newNodeEpochRequest(node,key,now,false)
}
func (e *SuccessorEpoch) NewNodeReadinessRequest(node string,key ed25519.PrivateKey,now time.Time)([]byte,error){
 return e.newNodeEpochRequest(node,key,now,true)
}
func (e *SuccessorEpoch) verifyNodeEpochRequest(raw []byte,node string,now time.Time,ready,fresh bool)(nodeEpochRequest,error){
 var q nodeEpochRequest
 magic,purpose:=nodeActivationMagic,"rovunet/node-successor-activate/v1"
 if ready{magic,purpose=nodeEpochReadyMagic,"rovunet/node-successor-readiness/v1"}
 if !e.nodeAllowed(node,ready)||!bytes.HasPrefix(raw,[]byte(magic))||len(raw)>maxNodeEpochFrame||
  !verifySuccessorCanonicalSigned(raw[len(magic):],ed25519.PublicKey(e.certificate.Successor),maxNodeEpochFrame,&q)||
  q.Purpose!=purpose||q.Binding!=e.binding||q.Node!=node||!federation.ID(q.Nonce)||q.Issued<=0||
  fresh&&!freshSuccessorChallenge(q.Issued,now)||!bytes.Equal(q.GenesisACK,e.genesisACK){return q,errors.New("invalid, stale or foreign epoch node challenge")}
 return q,nil
}
func nodeEpochReceiptFor(raw []byte,q nodeEpochRequest,ready bool)nodeEpochReceipt{
 purpose:=nodeActivationReceiptPurpose;if ready{purpose=nodeEpochReadyReceiptPurpose}
 return nodeEpochReceipt{Purpose:purpose,Binding:q.Binding,Node:q.Node,Nonce:q.Nonce,Issued:q.Issued,RequestSHA:standbyDigest(raw)}
}
func openNodeEpochRequest(f *os.File,raw []byte,old ed25519.PublicKey,node string,pub ed25519.PublicKey,now time.Time,fresh bool)(*SuccessorEpoch,nodeEpochRequest,error){
 var q nodeEpochRequest
 if !IsNodeActivationRequest(raw)||len(raw)>maxNodeEpochFrame{return nil,q,errors.New("invalid activation frame")}
 proof,cert,e:=nodePreparedLocal(f,old,node,pub,now);if e!=nil{return nil,q,e}
 recipient,ack,e:=readNodeSuccessorPins(f,proof,old,cert,node);if e!=nil{return nil,q,e}
 // Decode only to obtain the proposed genesis anchor. Authority comes from
 // the independent locally pinned ACK and certified successor signature.
 var env envelope
 if !standbyCanonical(raw[len(nodeActivationMagic):],&env)||!standbyCanonical(env.Payload,&q){return nil,q,errors.New("invalid activation frame")}
 epoch,e:=NewSuccessorEpoch(proof,old,cert,recipient,ack,q.Binding.GenesisDigest,q.GenesisACK);if e!=nil{return nil,q,e}
 q,e=epoch.verifyNodeEpochRequest(raw,node,now,false,fresh)
 return epoch,q,e
}

// The first activation challenge is retained exactly. Retry uses a fresh
// nonce for the same anchor, never changes the durable authority binding.
func ActivateNodeSuccessor(dir string,raw []byte,old ed25519.PublicKey,node string,key ed25519.PrivateKey,now time.Time)([]byte,error){
 if len(key)!=ed25519.PrivateKeySize{return nil,errors.New("node signing key unavailable")}
 pub:=key.Public().(ed25519.PublicKey)
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,e};defer f.Close()
 epoch,q,e:=openNodeEpochRequest(f,raw,old,node,pub,now,true);if e!=nil{return nil,e}
 saved,e:=readStandbyFileLimit(f,NodeSuccessorActivationName,maxNodeEpochFrame)
 if e==nil{
  prior,_,e:=openNodeEpochRequest(f,saved,old,node,pub,now,false)
  if e!=nil||prior.binding!=epoch.binding||!bytes.Equal(prior.genesisACK,epoch.genesisACK){return nil,errors.New("conflicting or corrupt node activation")}
  if _,_,e=readNodeGrantHighwater(f,epoch);e!=nil{return nil,e}
  if e=f.Sync();e!=nil{return nil,e}
 }else if errors.Is(e,unix.ENOENT){
  // Publish the genesis highwater first. Recovery of an interrupted first
  // activation can finish only when this exact untouched anchor survives.
  hw,x:=readStandbyFileLimit(f,NodeSuccessorGrantHighwaterName,4096)
  if errors.Is(x,unix.ENOENT){
   if x=publishStandbyRaw(f,NodeSuccessorGrantHighwaterName,epoch.genesisACK,false);x!=nil{return nil,x}
  }else if x!=nil||!bytes.Equal(hw,epoch.genesisACK){return nil,errors.New("missing activation with foreign or advanced highwater")}
  if e=publishStandbyRaw(f,NodeSuccessorActivationName,raw,false);e!=nil{return nil,e}
 }else{return nil,e}
 return Sign(nodeEpochReceiptFor(raw,q,false),key)
}

// Readiness is an actual runtime check, not inferred from activation. All
// prior markers and independently pinned genesis ACK are revalidated on
// every request; retired nodes cannot issue a ready receipt. No grant,
// inspect, close or other ordinary command is enabled by this path.
func NodeSuccessorReadiness(dir string,raw []byte,old ed25519.PublicKey,node string,key ed25519.PrivateKey,check func()error,now time.Time)([]byte,error){
 if len(key)!=ed25519.PrivateKeySize||check==nil{return nil,errors.New("node readiness identity unavailable")}
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,e};defer f.Close()
 saved,e:=readStandbyFileLimit(f,NodeSuccessorActivationName,maxNodeEpochFrame);if e!=nil{return nil,errors.New("durable node activation required")}
 epoch,_,e:=openNodeEpochRequest(f,saved,old,node,key.Public().(ed25519.PublicKey),now,false);if e!=nil{return nil,e}
 if _,_,e=readNodeGrantHighwater(f,epoch);e!=nil{return nil,e}
 q,e:=epoch.verifyNodeEpochRequest(raw,node,now,true,true);if e!=nil{return nil,e}
 if e=check();e!=nil{return nil,errors.New("strict epoch node readiness check failed")}
 return Sign(nodeEpochReceiptFor(raw,q,true),key)
}
func (e *SuccessorEpoch) verifyNodeReceipt(node string,raw,receipt []byte,now time.Time,ready bool)error{
 q,err:=e.verifyNodeEpochRequest(raw,node,now,ready,true);if err!=nil{return err}
 var r nodeEpochReceipt
 for _,n:=range e.certificate.Roster{
  if n.ID==node&&verifySuccessorCanonicalSigned(receipt,ed25519.PublicKey(n.Key),4096,&r)&&r==nodeEpochReceiptFor(raw,q,ready){return nil}
 }
 return errors.New("invalid successor node receipt")
}
func (e *SuccessorEpoch) VerifyNodeReadiness(node string,raw,receipt []byte,now time.Time)error{
 return e.verifyNodeReceipt(node,raw,receipt,now,true)
}

// A promotion gate requires the exact genesis ledger and a fresh activation
// receipt from every certified node, including retired nodes. This verifier
// does not publish an operational writer or authorize a ledger mutation.
func (e *SuccessorEpoch) VerifyAllNodeActivations(l *Ledger,evidence map[string]NodeActivatedEvidence,now time.Time)error{
 if !e.ledgerOK(l){return errors.New("complete certified activation roster required")}
 raw,err:=json.Marshal(l);if err!=nil||standbyDigest(raw)!=e.certificate.LedgerSHA{return errors.New("activation requires exact genesis ledger")}
 return e.verifyActivationRoster(evidence,now)
}
func (e *SuccessorEpoch) verifyActivationRoster(evidence map[string]NodeActivatedEvidence,now time.Time)error{
 if !e.valid()||len(evidence)!=len(e.certificate.Roster){return errors.New("complete certified activation roster required")}
 for _,n:=range e.certificate.Roster{
  ev,ok:=evidence[n.ID]
  if !ok||e.verifyNodeReceipt(n.ID,ev.Request,ev.Receipt,now,false)!=nil{return errors.New("missing or invalid node activation receipt")}
 }
 return nil
}
