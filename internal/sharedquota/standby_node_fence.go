//go:build linux

package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "time"

 "filippo.io/age"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "golang.org/x/sys/unix"
)

// Public, authenticated proofs only; no account data or private key.
type HandoverProof struct{
 Proposal []byte `json:"proposal"`
 ACK []byte `json:"ack"`
 Seal []byte `json:"seal"`
}

func verifyHandoverProof(proof HandoverProof,old ed25519.PublicKey)(handoverProposalBody,error){
 var b handoverProposalBody
 if handoverVerify(proof.Proposal,old,&b)!=nil{return b,errors.New("old controller handover signature unavailable")}
 standby,e:=hex.DecodeString(b.Pins.Standby);if e!=nil{return b,errors.New("invalid handover ACK pin")}
 recipient,e:=age.ParseX25519Recipient(b.Pins.Recipient);if e!=nil{return b,e}
 pins,e:=makeStandbyPins(old,recipient,ed25519.PublicKey(standby));if e!=nil{return b,e}
 b,e=parseHandoverProposal(proof.Proposal,pins,old,ed25519.PublicKey(standby));if e!=nil{return b,e}
 if VerifyStandbyACK(proof.ACK,old,recipient,ed25519.PublicKey(standby),b.Sequence,b.Previous,b.Digest)!=nil||
  verifyHandoverSeal(proof.Proposal,proof.ACK,proof.Seal,b,ed25519.PublicKey(standby))!=nil{return b,errors.New("terminal handover proof not verified")}
 return b,nil
}

// ReadSealedStandbyHandover returns the exact encrypted-store checkpoint in
// memory plus its independently authenticated terminal proof. It must not be
// published as an operational ledger. Unlike a daily backup it requires the
// authoritative current highwater and terminal seal under the same lock.
func ReadSealedStandbyHandover(dir string,old ed25519.PublicKey,identity *age.X25519Identity,standby ed25519.PublicKey)(*StandbyCheckpoint,HandoverProof,error){
 var proof HandoverProof
 if identity==nil{return nil,proof,errors.New("missing standby identity")}
 pins,e:=makeStandbyPins(old,identity.Recipient(),standby);if e!=nil{return nil,proof,e}
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,proof,e};defer f.Close()
 return readSealedHandoverLocked(f,pins,old,identity,standby)
}

func readSealedHandoverLocked(f *os.File,pins standbyPins,old ed25519.PublicKey,identity *age.X25519Identity,standby ed25519.PublicKey)(*StandbyCheckpoint,HandoverProof,error){
 var proof HandoverProof
 var e error
 if _,e=readStandbyFile(f,standbyPendingName);!errors.Is(e,unix.ENOENT){return nil,proof,errors.New("pending checkpoint recovery required")}
 r,cp,e:=loadStandbyRecord(f,standbyStateName,pins,old,identity,standby);if e!=nil||cp==nil{return nil,proof,errors.New("no committed handover checkpoint")}
 raw,e:=readStandbyFileLimit(f,standbyHandoverSealName,4*maxHandoverProof);if e!=nil{return nil,proof,e}
 var rec handoverReceiverRecord
 if !standbyCanonical(raw,&rec){return nil,proof,errors.New("invalid terminal seal record")}
 proof=HandoverProof{Proposal:rec.Proposal,ACK:r.ACK,Seal:rec.Seal}
 b,e:=verifyHandoverProof(proof,old);if e!=nil{return nil,HandoverProof{},e}
 ledger,e:=json.Marshal(cp.Ledger);if e!=nil{return nil,HandoverProof{},e}
 if b.Pins!=pins||b.Sequence!=r.Sequence||b.Previous!=r.Previous||b.Digest!=r.Digest||b.LedgerSHA!=standbyDigest(ledger)||
  !independentHandoverSuccessor(cp.Ledger,b.Successor){return nil,HandoverProof{},errors.New("terminal seal differs from current highwater")}
 if e=f.Sync();e!=nil{return nil,HandoverProof{},e}
 return cp,proof,nil
}

// Epoch one is the initial one-way transition from the v2.3.0 key pin.
// This phase only fences: both old and successor are barred from ALL regular
// agent operations. Grant traffic already provisioned is not stopped or reset.
const NodeFenceName = "authority-fence.v1"
const NodeStandbyPinName = "authority-standby-pin.v1"
const nodeFenceMagic = "RVNODEF1\n"
const nodeFencePurpose = "rovunet/node-planned-authority-fence/v1"
const nodeFenceReceiptPurpose = "rovunet/node-planned-authority-fence-receipt/v1"
const maxNodeFenceWire = 128*1024

type nodeFenceRequest struct{
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Epoch int `json:"epoch"`
 Node string `json:"node"`
 Nonce string `json:"nonce"`
 Issued int64 `json:"issued"`
 Proof HandoverProof `json:"proof"`
}
type nodeFenceReceipt struct{
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Epoch int `json:"epoch"`
 Node string `json:"node"`
 Controller string `json:"logical_controller"`
 Successor []byte `json:"successor_public_key"`
 Sequence uint64 `json:"sequence"`
 Digest string `json:"digest"`
 ProofSHA string `json:"proof_sha256"`
 RequestSHA string `json:"request_sha256"`
 Nonce string `json:"nonce"`
 Issued int64 `json:"issued"`
}
func IsNodeFenceRequest(raw []byte)bool{return bytes.HasPrefix(raw,[]byte(nodeFenceMagic))}

func proofDigest(proof HandoverProof)string{b,_:=json.Marshal(proof);return standbyDigest(b)}

// A fresh successor signature proves possession, never transports the secret.
// No old key or standalone backup can issue a fence request.
func NewNodeFenceRequest(proof HandoverProof,old ed25519.PublicKey,node string,successor ed25519.PrivateKey,now time.Time)([]byte,error){
 b,e:=verifyHandoverProof(proof,old)
 if e!=nil||len(successor)!=ed25519.PrivateKeySize||!bytes.Equal(successor.Public().(ed25519.PublicKey),b.Successor)||!federation.ID(node)||now.Unix()<=0{
  return nil,errors.New("independent successor proof or node identity unavailable")
 }
 raw,e:=Sign(nodeFenceRequest{Version:1,Purpose:nodeFencePurpose,Epoch:1,Node:node,Nonce:ID(),Issued:now.Unix(),Proof:proof},successor)
 if e!=nil||len(raw)+len(nodeFenceMagic)>maxNodeFenceWire{return nil,errors.New("invalid node fence request")}
 return append([]byte(nodeFenceMagic),raw...),nil
}

// Strict canonical outer envelope and payload; authenticated with the public
// successor from the old+standby terminal proof, not an arbitrary supplied pin.
func verifyNodeFenceRequest(raw []byte,old ed25519.PublicKey,node string,now time.Time,fresh bool)(nodeFenceRequest,handoverProposalBody,error){
 var q nodeFenceRequest;var b handoverProposalBody
 if !IsNodeFenceRequest(raw)||len(raw)>maxNodeFenceWire||!federation.ID(node){return q,b,errors.New("invalid node fence frame")}
 var env envelope
 if !standbyCanonical(raw[len(nodeFenceMagic):],&env)||!standbyCanonical(env.Payload,&q)||
  q.Version!=1||q.Purpose!=nodeFencePurpose||q.Epoch!=1||q.Node!=node||!federation.ID(q.Nonce)||q.Issued<=0||
  fresh&&(q.Issued<now.Add(-2*time.Minute).Unix()||q.Issued>now.Add(time.Minute).Unix()){
  return q,b,errors.New("invalid or stale node fence scope")
 }
 b,e:=verifyHandoverProof(q.Proof,old)
 if e!=nil||!ed25519.Verify(ed25519.PublicKey(b.Successor),env.Payload,env.Signature){return q,b,errors.New("successor proof of possession rejected")}
 return q,b,nil
}
func nodeFenceReceiptFor(raw []byte,q nodeFenceRequest,b handoverProposalBody,old ed25519.PublicKey)nodeFenceReceipt{
 return nodeFenceReceipt{Version:1,Purpose:nodeFenceReceiptPurpose,Epoch:1,Node:q.Node,Controller:BindingID(old),Successor:b.Successor,Sequence:b.Sequence,Digest:b.Digest,
  ProofSHA:proofDigest(q.Proof),RequestSHA:standbyDigest(raw),Nonce:q.Nonce,Issued:q.Issued}
}

// The actual node agent must hold its existing write.lock throughout this
// check and all grant/ready execution; a marker of any type fails closed.
func RequireNodeUnfenced(dir string)error{
 for _,name:=range []string{NodeFenceName,NodeSuccessorPrepareName,NodeSuccessorPinName,NodeSuccessorActivationName,NodeSuccessorGrantHighwaterName}{
  if _,e:=os.Lstat(filepath.Join(dir,name));!os.IsNotExist(e){return errors.New("node authority fenced or marker unavailable")}
 }
 return nil
}

// Pin locally using independently verified public recipient/ACK identity;
// never learn the standby trust root from the handover request itself.
// This is not a network request. An existing or partially installed pin
// is never replaced automatically. Caller holds the node write.lock.
type nodeStandbyPin struct{
 Version int `json:"version"`
 Node string `json:"node"`
 Pins standbyPins `json:"pins"`
}
func PinNodeStandby(dir string,old ed25519.PublicKey,node string,recipient *age.X25519Recipient,standby ed25519.PublicKey)error{
 pins,e:=makeStandbyPins(old,recipient,standby);if e!=nil||!federation.ID(node){return errors.New("invalid independent node standby pins")}
 if e=RequireNodeUnfenced(dir);e!=nil{return e}
 f,e:=lockStandbyStore(dir);if e!=nil{return e};defer f.Close()
 raw,e:=json.Marshal(nodeStandbyPin{Version:1,Node:node,Pins:pins});if e!=nil{return e}
 existing,e:=readStandbyFileLimit(f,NodeStandbyPinName,4096)
 if e==nil{if !bytes.Equal(existing,raw){return errors.New("node standby trust pin already differs")};return f.Sync()}
 if !errors.Is(e,unix.ENOENT){return e}
 return publishStandbyRaw(f,NodeStandbyPinName,raw,false)
}
func readNodeStandbyPin(f *os.File,node string,expected standbyPins)error{
 raw,e:=readStandbyFileLimit(f,NodeStandbyPinName,4096);if e!=nil{return errors.New("independent local node standby pin unavailable")}
 var pin nodeStandbyPin
 if !standbyCanonical(raw,&pin)||pin!=(nodeStandbyPin{Version:1,Node:node,Pins:expected}){return errors.New("node standby trust pin does not match terminal proof")}
 return nil
}

// Store the exact first valid successor request no-replace and fsync. A
// fresh challenge for the same proof confirms the durable fence after restart;
// a different successor/checkpoint can never overwrite it. Caller holds the
// node write.lock, serializing against all regular commands before effects.
func FenceNode(dir string,raw []byte,old ed25519.PublicKey,node string,nodeKey ed25519.PrivateKey,now time.Time)([]byte,error){
 q,b,e:=verifyNodeFenceRequest(raw,old,node,now,true);if e!=nil{return nil,e}
 if len(nodeKey)!=ed25519.PrivateKeySize||bytes.Equal(nodeKey.Public().(ed25519.PublicKey),b.Successor)||bytes.Equal(nodeKey.Public().(ed25519.PublicKey),old)||hex.EncodeToString(nodeKey.Public().(ed25519.PublicKey))==b.Pins.Standby{return nil,errors.New("node signing identity not independent")}
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,e};defer f.Close()
 if e=readNodeStandbyPin(f,node,b.Pins);e!=nil{return nil,e}
 saved,e:=readStandbyFileLimit(f,NodeFenceName,maxNodeFenceWire)
 if e==nil{
  prev,_,e:=verifyNodeFenceRequest(saved,old,node,now,false)
  if e!=nil||proofDigest(prev.Proof)!=proofDigest(q.Proof){return nil,errors.New("conflicting or corrupt node fence")}
  if e=f.Sync();e!=nil{return nil,e}
 }else if errors.Is(e,unix.ENOENT){
  var st unix.Stat_t
  for _,name:=range []string{NodeSuccessorPrepareName,NodeSuccessorPinName,NodeSuccessorActivationName,NodeSuccessorGrantHighwaterName}{
   if e=unix.Fstatat(int(f.Fd()),name,&st,unix.AT_SYMLINK_NOFOLLOW);!errors.Is(e,unix.ENOENT){return nil,errors.New("successor state exists without node fence")}
  }
  if e=publishStandbyRaw(f,NodeFenceName,raw,false);e!=nil{return nil,e}
 }else{return nil,e}
 return Sign(nodeFenceReceiptFor(raw,q,b,old),nodeKey)
}

type NodeFenceEvidence struct{
 Request []byte
 Receipt []byte
}
func VerifyNodeFenceEvidence(proof HandoverProof,old ed25519.PublicKey,node Node,evidence NodeFenceEvidence,now time.Time)error{
 q,b,e:=verifyNodeFenceRequest(evidence.Request,old,node.ID,now,true)
 if e!=nil||proofDigest(q.Proof)!=proofDigest(proof){return errors.New("node fence evidence differs from terminal proof")}
 var r nodeFenceReceipt
 if len(evidence.Receipt)>4096||Verify(evidence.Receipt,ed25519.PublicKey(node.PublicKey),&r)!=nil{return errors.New("node fence receipt signature rejected")}
 expected,e:=json.Marshal(nodeFenceReceiptFor(evidence.Request,q,b,old));if e!=nil{return e}
 actual,e:=json.Marshal(r);if e!=nil||!bytes.Equal(expected,actual){return errors.New("node fence receipt does not match fresh challenge")}
 return nil
}

// Exact roster, even retired nodes, must provide current signed evidence.
// It is not a promotion API; the old logical identity stays intact. A stale,
// offline or missing receipt is an explicit blocker, never budget evidence.
func VerifyAllNodeFences(l *Ledger,proof HandoverProof,old ed25519.PublicKey,evidence map[string]NodeFenceEvidence,now time.Time)error{
 b,e:=verifyHandoverProof(proof,old)
 if e!=nil||l==nil||l.Validate()!=nil||l.Controller!=BindingID(old)||!independentHandoverSuccessor(l,b.Successor){return errors.New("invalid handover ledger or proof")}
 raw,e:=json.Marshal(l);if e!=nil||standbyDigest(raw)!=b.LedgerSHA{return errors.New("handover ledger differs from terminal checkpoint")}
 for _,a:=range l.Accounts{if a.Legacy!=nil{return errors.New("local legacy authority cannot be fenced by this protocol")}}
 if len(evidence)!=len(l.Nodes){return errors.New("all enrolled and retired nodes must prove current fences")}
 for _,n:=range l.Nodes{
  ev,ok:=evidence[n.ID];if !ok||VerifyNodeFenceEvidence(proof,old,n,ev,now)!=nil{return fmt.Errorf("node %s fence missing, stale or invalid",n.ID)}
 }
 return nil
}
