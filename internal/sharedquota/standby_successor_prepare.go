//go:build linux

package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "encoding/hex"
 "encoding/json"
 "errors"
 "time"

 "filippo.io/age"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "golang.org/x/sys/unix"
)

// These are PREPARATION records, not permission to serve feeds or allocate.
// The next writer also needs a verified ledger/replication gate and custody
// of restricted management transport. Epoch one cannot be rolled back.
const standbySuccessorPrepareName = "successor-prepare.v1"
const NodeSuccessorPrepareName = "authority-successor-prepare.v1"
const successorIntentPurpose = "rovunet/standby-successor-prepare-intent/v1"
const successorCertificatePurpose = "rovunet/standby-successor-prepare-certificate/v1"
const nodePrepareMagic = "RVNODEP1\n"
const nodePreparePurpose = "rovunet/node-successor-prepare/v1"
const nodePreparedReceiptPurpose = "rovunet/node-successor-prepared-receipt/v1"
const maxSuccessorCertificate = 128*1024
const maxNodePrepareWire = 256*1024

type successorIntent struct{
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Epoch int `json:"epoch"`
 Controller string `json:"logical_controller"`
 ProofSHA string `json:"proof_sha256"`
 Nonce string `json:"nonce"`
 Issued int64 `json:"issued"`
}
type successorRosterNode struct{
 ID string `json:"id"`
 Key []byte `json:"public_key"`
 Retired bool `json:"retired"`
}
type successorCertificate struct{
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Epoch int `json:"epoch"`
 Controller string `json:"logical_controller"`
 Successor []byte `json:"successor_public_key"`
 ProofSHA string `json:"proof_sha256"`
 Sequence uint64 `json:"sequence"`
 Digest string `json:"digest"`
 LedgerSHA string `json:"ledger_sha256"`
 IntentSHA string `json:"intent_sha256"`
 EvidenceSHA string `json:"evidence_sha256"`
 Issued int64 `json:"issued"`
 Roster []successorRosterNode `json:"roster"`
}
type successorPreparation struct{
 Intent []byte `json:"intent"`
 Evidence map[string]NodeFenceEvidence `json:"evidence"`
 Certificate []byte `json:"certificate"`
}

func verifySuccessorCanonicalSigned(raw []byte,pub ed25519.PublicKey,max int,out any)bool{
 var env envelope
 return len(raw)>0&&len(raw)<=max&&len(pub)==ed25519.PublicKeySize&&standbyCanonical(raw,&env)&&
  ed25519.Verify(pub,env.Payload,env.Signature)&&standbyCanonical(env.Payload,out)
}
func freshSuccessorChallenge(issued int64,now time.Time)bool{
 return issued>0&&issued>=now.Add(-2*time.Minute).Unix()&&issued<=now.Add(time.Minute).Unix()
}
func NewSuccessorPrepareIntent(proof HandoverProof,old ed25519.PublicKey,successor ed25519.PrivateKey,now time.Time)([]byte,error){
 b,e:=verifyHandoverProof(proof,old)
 if e!=nil||len(successor)!=ed25519.PrivateKeySize||!bytes.Equal(successor.Public().(ed25519.PublicKey),b.Successor)||now.Unix()<=0{
  return nil,errors.New("successor prepare requires independently proven signer")
 }
 return Sign(successorIntent{Version:1,Purpose:successorIntentPurpose,Epoch:1,Controller:BindingID(old),ProofSHA:proofDigest(proof),Nonce:ID(),Issued:now.Unix()},successor)
}
func verifySuccessorIntent(raw []byte,proof HandoverProof,old ed25519.PublicKey,b handoverProposalBody,now time.Time)bool{
 var q successorIntent
 return verifySuccessorCanonicalSigned(raw,b.Successor,4096,&q)&&q.Version==1&&q.Purpose==successorIntentPurpose&&q.Epoch==1&&q.Controller==BindingID(old)&&
  q.ProofSHA==proofDigest(proof)&&federation.ID(q.Nonce)&&freshSuccessorChallenge(q.Issued,now)
}
func successorRoster(l *Ledger)[]successorRosterNode{
 out:=make([]successorRosterNode,0,len(l.Nodes))
 for _,n:=range l.Nodes{out=append(out,successorRosterNode{ID:n.ID,Key:n.PublicKey,Retired:n.Retired})}
 return out
}
func successorCertificateFor(l *Ledger,proof HandoverProof,old ed25519.PublicKey,b handoverProposalBody,intent []byte,evidence map[string]NodeFenceEvidence,issued int64)(successorCertificate,error){
 raw,e:=json.Marshal(evidence);if e!=nil||len(raw)>MaxState{return successorCertificate{},errors.New("invalid fence evidence size")}
 return successorCertificate{Version:1,Purpose:successorCertificatePurpose,Epoch:1,Controller:BindingID(old),Successor:b.Successor,ProofSHA:proofDigest(proof),
  Sequence:b.Sequence,Digest:b.Digest,LedgerSHA:b.LedgerSHA,IntentSHA:standbyDigest(intent),EvidenceSHA:standbyDigest(raw),Issued:issued,Roster:successorRoster(l)},nil
}
func verifySuccessorCertificate(raw []byte,proof HandoverProof,old ed25519.PublicKey)(successorCertificate,error){
 var c successorCertificate
 b,e:=verifyHandoverProof(proof,old);if e!=nil{return c,e}
 ack,e:=hex.DecodeString(b.Pins.Standby)
 if e!=nil||!verifySuccessorCanonicalSigned(raw,ed25519.PublicKey(ack),maxSuccessorCertificate,&c)||c.Version!=1||c.Purpose!=successorCertificatePurpose||c.Epoch!=1||
  c.Controller!=BindingID(old)||!bytes.Equal(c.Successor,b.Successor)||c.ProofSHA!=proofDigest(proof)||c.Sequence!=b.Sequence||c.Digest!=b.Digest||c.LedgerSHA!=b.LedgerSHA||
  !standbyPosition(2,c.IntentSHA)||!standbyPosition(2,c.EvidenceSHA)||c.Issued<=0||c.Roster==nil||len(c.Roster)>256{return c,errors.New("invalid standby successor certificate")}
 ids,keys:=map[string]bool{},map[string]bool{}
 for _,n:=range c.Roster{
  if !federation.ID(n.ID)||len(n.Key)!=ed25519.PublicKeySize||ids[n.ID]||keys[string(n.Key)]||bytes.Equal(n.Key,old)||bytes.Equal(n.Key,ack)||bytes.Equal(n.Key,c.Successor){
   return c,errors.New("invalid independent node roster in successor certificate")
  }
  ids[n.ID]=true;keys[string(n.Key)]=true
 }
 return c,nil
}
func exactPreparedCertificate(l *Ledger,proof HandoverProof,old ed25519.PublicKey,rec successorPreparation)(successorCertificate,error){
 c,e:=verifySuccessorCertificate(rec.Certificate,proof,old);if e!=nil{return c,e}
 b,e:=verifyHandoverProof(proof,old);if e!=nil{return c,e}
 at:=time.Unix(c.Issued,0)
 if !verifySuccessorIntent(rec.Intent,proof,old,b,at)||VerifyAllNodeFences(l,proof,old,rec.Evidence,at)!=nil{return c,errors.New("retained preparation lacks the exact fresh evidence at issuance")}
 want,e:=successorCertificateFor(l,proof,old,b,rec.Intent,rec.Evidence,c.Issued);if e!=nil{return c,e}
 a,e:=json.Marshal(c);if e!=nil{return c,e}
 w,e:=json.Marshal(want);if e!=nil||!bytes.Equal(a,w){return c,errors.New("retained preparation evidence differs from certificate")}
 return c,nil
}

// The ACK identity on the terminally sealed standby attests the exact roster
// only after checking EVERY current fence (including retired nodes) and a
// fresh successor intent. The evidence and certificate are committed together
// before response. Old daily backups, missing seals and stale receipts cannot
// issue fresh certificates. Exact retry recovers an already committed result.
func PrepareStandbySuccessor(dir string,old ed25519.PublicKey,identity *age.X25519Identity,ackKey ed25519.PrivateKey,intent []byte,evidence map[string]NodeFenceEvidence,now time.Time)([]byte,error){
 if identity==nil||len(ackKey)!=ed25519.PrivateKeySize{return nil,errors.New("standby preparation identity unavailable")}
 ack:=ackKey.Public().(ed25519.PublicKey)
 pins,e:=makeStandbyPins(old,identity.Recipient(),ack);if e!=nil{return nil,e}
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,e};defer f.Close()
 cp,proof,e:=readSealedHandoverLocked(f,pins,old,identity,ack);if e!=nil{return nil,e}
 saved,e:=readStandbyFileLimit(f,standbySuccessorPrepareName,MaxState)
 if e==nil{
  var rec successorPreparation
  if !standbyCanonical(saved,&rec)||!bytes.Equal(rec.Intent,intent){return nil,errors.New("different or corrupt standby successor preparation")}
  supplied,er:=json.Marshal(evidence);if er!=nil{return nil,er}
  retained,er:=json.Marshal(rec.Evidence);if er!=nil||!bytes.Equal(supplied,retained){return nil,errors.New("different successor preparation evidence")}
  if _,e=exactPreparedCertificate(cp.Ledger,proof,old,rec);e!=nil{return nil,e}
  if e=f.Sync();e!=nil{return nil,e}
  return rec.Certificate,nil
 }
 if !errors.Is(e,unix.ENOENT){return nil,e}
 b,e:=verifyHandoverProof(proof,old);if e!=nil{return nil,e}
 if now.Unix()<=0||!verifySuccessorIntent(intent,proof,old,b,now)||VerifyAllNodeFences(cp.Ledger,proof,old,evidence,now)!=nil{return nil,errors.New("fresh successor intent and all exact node fences required")}
 c,e:=successorCertificateFor(cp.Ledger,proof,old,b,intent,evidence,now.Unix());if e!=nil{return nil,e}
 cert,e:=Sign(c,ackKey);if e!=nil||len(cert)>maxSuccessorCertificate{return nil,errors.New("successor certificate exceeds limit")}
 rec:=successorPreparation{Intent:intent,Evidence:evidence,Certificate:cert}
 if _,e=exactPreparedCertificate(cp.Ledger,proof,old,rec);e!=nil{return nil,e}
 raw,e:=json.Marshal(rec);if e!=nil||len(raw)>MaxState{return nil,errors.New("successor preparation exceeds limit")}
 if e=publishStandbyRaw(f,standbySuccessorPrepareName,raw,false);e!=nil{return nil,e}
 return cert,nil
}

// Read back the committed public certificate after process restart or loss
// of the caller's intent. Revalidate the retained evidence against the exact
// terminal checkpoint under the same lock. No plaintext export or signer
// activation is performed, and missing records never initiate preparation.
func ReadPreparedStandbySuccessor(dir string,old ed25519.PublicKey,identity *age.X25519Identity,ack ed25519.PublicKey)(*StandbyCheckpoint,HandoverProof,[]byte,error){
 var proof HandoverProof
 if identity==nil{return nil,proof,nil,errors.New("standby identity unavailable")}
 pins,e:=makeStandbyPins(old,identity.Recipient(),ack);if e!=nil{return nil,proof,nil,e}
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,proof,nil,e};defer f.Close()
 cp,proof,e:=readSealedHandoverLocked(f,pins,old,identity,ack);if e!=nil{return nil,HandoverProof{},nil,e}
 raw,e:=readStandbyFileLimit(f,standbySuccessorPrepareName,MaxState);if e!=nil{return nil,HandoverProof{},nil,e}
 var rec successorPreparation
 if !standbyCanonical(raw,&rec){return nil,HandoverProof{},nil,errors.New("invalid retained standby successor preparation")}
 if _,e=exactPreparedCertificate(cp.Ledger,proof,old,rec);e!=nil{return nil,HandoverProof{},nil,e}
 if e=f.Sync();e!=nil{return nil,HandoverProof{},nil,e}
 return cp,proof,rec.Certificate,nil
}

// Node-local preparation. Only the public certificate and a successor-signed
// fresh challenge are transported. The old logical controller ID remains
// stable; a new authority signing key does not change any grant identity.
type nodePrepareRequest struct{
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Epoch int `json:"epoch"`
 Node string `json:"node"`
 Controller string `json:"logical_controller"`
 Nonce string `json:"nonce"`
 Issued int64 `json:"issued"`
 Certificate []byte `json:"certificate"`
}
type nodePreparedReceipt struct{
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Epoch int `json:"epoch"`
 Node string `json:"node"`
 Controller string `json:"logical_controller"`
 CertificateSHA string `json:"certificate_sha256"`
 RequestSHA string `json:"request_sha256"`
 Nonce string `json:"nonce"`
 Issued int64 `json:"issued"`
}
func IsNodePrepareRequest(raw []byte)bool{return bytes.HasPrefix(raw,[]byte(nodePrepareMagic))}
func NewNodePrepareRequest(proof HandoverProof,old ed25519.PublicKey,cert []byte,node string,successor ed25519.PrivateKey,now time.Time)([]byte,error){
 c,e:=verifySuccessorCertificate(cert,proof,old)
 if e!=nil||len(successor)!=ed25519.PrivateKeySize||!bytes.Equal(successor.Public().(ed25519.PublicKey),c.Successor)||!federation.ID(node)||now.Unix()<=0{return nil,errors.New("invalid prepared successor identity")}
 q:=nodePrepareRequest{Version:1,Purpose:nodePreparePurpose,Epoch:1,Node:node,Controller:c.Controller,Nonce:ID(),Issued:now.Unix(),Certificate:cert}
 raw,e:=Sign(q,successor);if e!=nil||len(raw)+len(nodePrepareMagic)>maxNodePrepareWire{return nil,errors.New("invalid successor prepare frame")}
 return append([]byte(nodePrepareMagic),raw...),nil
}
func verifyNodePrepareRequest(raw []byte,proof HandoverProof,old ed25519.PublicKey,node string,nodePub ed25519.PublicKey,now time.Time,fresh bool)(nodePrepareRequest,error){
 var q nodePrepareRequest
 if !IsNodePrepareRequest(raw)||len(raw)>maxNodePrepareWire{return q,errors.New("invalid successor prepare frame")}
 var env envelope
 if !standbyCanonical(raw[len(nodePrepareMagic):],&env)||!standbyCanonical(env.Payload,&q)||q.Version!=1||q.Purpose!=nodePreparePurpose||
  q.Epoch!=1||q.Node!=node||q.Controller!=BindingID(old)||!federation.ID(node)||!federation.ID(q.Nonce)||q.Issued<=0||fresh&&!freshSuccessorChallenge(q.Issued,now){return q,errors.New("invalid or stale prepare challenge")}
 c,e:=verifySuccessorCertificate(q.Certificate,proof,old)
 if e!=nil||!ed25519.Verify(ed25519.PublicKey(c.Successor),env.Payload,env.Signature){return q,errors.New("successor preparation signature unavailable")}
 for _,n:=range c.Roster{if n.ID==node&&bytes.Equal(n.Key,nodePub){return q,nil}}
 return q,errors.New("node missing from certified roster or signing pin differs")
}
func preparedReceiptFor(raw []byte,q nodePrepareRequest)nodePreparedReceipt{
 return nodePreparedReceipt{Version:1,Purpose:nodePreparedReceiptPurpose,Epoch:1,Node:q.Node,Controller:q.Controller,
  CertificateSHA:standbyDigest(q.Certificate),RequestSHA:standbyDigest(raw),Nonce:q.Nonce,Issued:q.Issued}
}

// The actual agent holds write.lock. It requires the already durable exact
// local fence, independent ACK pin and certified roster entry. A lost
// response is recoverable, but neither a stale fence nor a different
// certificate may overwrite the preparation. All regular agent commands
// are STILL blocked (even with a prepared successor), by design.
func PrepareNodeSuccessor(dir string,raw []byte,old ed25519.PublicKey,node string,key ed25519.PrivateKey,now time.Time)([]byte,error){
 if len(key)!=ed25519.PrivateKeySize{return nil,errors.New("node signing key unavailable")}
 pub:=key.Public().(ed25519.PublicKey)
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,e};defer f.Close()
 fence,e:=readStandbyFileLimit(f,NodeFenceName,maxNodeFenceWire);if e!=nil{return nil,errors.New("durable prior node fence required")}
 prev,b,e:=verifyNodeFenceRequest(fence,old,node,now,false);if e!=nil{return nil,e}
 if e=readNodeStandbyPin(f,node,b.Pins);e!=nil{return nil,e}
 q,e:=verifyNodePrepareRequest(raw,prev.Proof,old,node,pub,now,true);if e!=nil{return nil,e}
 saved,e:=readStandbyFileLimit(f,NodeSuccessorPrepareName,maxNodePrepareWire)
 if e==nil{
  prior,e:=verifyNodePrepareRequest(saved,prev.Proof,old,node,pub,now,false)
  if e!=nil||!bytes.Equal(prior.Certificate,q.Certificate){return nil,errors.New("conflicting or corrupt node successor preparation")}
  if e=f.Sync();e!=nil{return nil,e}
 }else if errors.Is(e,unix.ENOENT){
  var st unix.Stat_t
  for _,name:=range []string{NodeSuccessorPinName,NodeSuccessorActivationName,NodeSuccessorGrantHighwaterName}{
   if e=unix.Fstatat(int(f.Fd()),name,&st,unix.AT_SYMLINK_NOFOLLOW);!errors.Is(e,unix.ENOENT){return nil,errors.New("successor state exists without preparation")}
  }
  if e=publishStandbyRaw(f,NodeSuccessorPrepareName,raw,false);e!=nil{return nil,e}
 }else{return nil,e}
 return Sign(preparedReceiptFor(raw,q),key)
}

type NodePreparedEvidence struct{Request,Receipt []byte}
func VerifyAllNodePreparations(l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,evidence map[string]NodePreparedEvidence,now time.Time)error{
 c,e:=verifySuccessorCertificate(cert,proof,old)
 if e!=nil||l==nil||l.Validate()!=nil||l.Controller!=c.Controller{return errors.New("invalid prepared ledger")}
 ledger,e:=json.Marshal(l);if e!=nil||standbyDigest(ledger)!=c.LedgerSHA{return errors.New("ledger differs from certified checkpoint")}
 roster,e:=json.Marshal(successorRoster(l));if e!=nil{return e}
 certified,e:=json.Marshal(c.Roster);if e!=nil||!bytes.Equal(roster,certified){return errors.New("certified roster differs from ledger")}
 for _,a:=range l.Accounts{if a.Legacy!=nil{return errors.New("legacy authority still not fenced")}}
 if len(evidence)!=len(l.Nodes){return errors.New("every enrolled and retired node must prove preparation")}
 for _,n:=range l.Nodes{
  ev,ok:=evidence[n.ID];if !ok{return errors.New("node preparation missing")}
  q,e:=verifyNodePrepareRequest(ev.Request,proof,old,n.ID,n.PublicKey,now,true)
  if e!=nil||!bytes.Equal(q.Certificate,cert){return errors.New("node preparation request not current or exact")}
  var r nodePreparedReceipt
  if !verifySuccessorCanonicalSigned(ev.Receipt,n.PublicKey,4096,&r)||r!=preparedReceiptFor(ev.Request,q){return errors.New("node preparation receipt invalid")}
 }
 return nil
}
