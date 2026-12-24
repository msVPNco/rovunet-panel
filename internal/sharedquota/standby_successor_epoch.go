//go:build linux

package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "io"

 "filippo.io/age"
)

const successorEpochCheckpointPurpose = "rovunet/standby-successor-epoch-checkpoint/v1"
const successorEpochACKPurpose = "rovunet/standby-successor-epoch-ack/v1"

type successorEpochBinding struct {
 Version int `json:"version"`
 Epoch int `json:"epoch"`
 Controller string `json:"logical_controller"`
 Pins standbyPins `json:"pins"`
 CertificateSHA string `json:"certificate_sha256"`
 GenesisSequence uint64 `json:"genesis_sequence"`
 GenesisDigest string `json:"genesis_digest"`
}
type successorEpochCheckpointBody struct {
 Purpose string `json:"purpose"`
 Binding successorEpochBinding `json:"binding"`
 Sequence uint64 `json:"sequence"`
 Previous string `json:"previous"`
 LedgerSHA string `json:"ledger_sha256"`
 Ledger []byte `json:"ledger"`
}
type successorEpochACKBody struct {
 Purpose string `json:"purpose"`
 Binding successorEpochBinding `json:"binding"`
 Sequence uint64 `json:"sequence"`
 Previous string `json:"previous"`
 Digest string `json:"digest"`
 LedgerSHA string `json:"ledger_sha256"`
 PermitRoot string `json:"grant_permit_root"`
}

// SuccessorEpoch is a verified replication context, NOT node authority.
// Only a valid terminal proof, certified successor and independent durable
// genesis ACK can construct it. It keeps the original logical controller
// while using the successor signing key. The zero value cannot be used.
type SuccessorEpoch struct {
 binding successorEpochBinding
 certificate successorCertificate
 recipient *age.X25519Recipient
 ack ed25519.PublicKey
 genesisACK []byte
}

func NewSuccessorEpoch(proof HandoverProof,old ed25519.PublicKey,cert []byte,recipient *age.X25519Recipient,ack ed25519.PublicKey,genesisDigest string,genesisACK []byte)(*SuccessorEpoch,error){
 c,pins,e:=successorGenesisPins(proof,old,cert,recipient,ack);if e!=nil{return nil,e}
 if c.Sequence>=^uint64(0)-1{return nil,errors.New("successor epoch sequence exhausted")}
 if e=VerifySuccessorGenesisACK(genesisACK,proof,old,cert,recipient,ack,genesisDigest);e!=nil{return nil,e}
 return &SuccessorEpoch{
  binding:successorEpochBinding{Version:1,Epoch:1,Controller:c.Controller,Pins:pins,CertificateSHA:standbyDigest(cert),GenesisSequence:c.Sequence+1,GenesisDigest:genesisDigest},
  certificate:c,recipient:recipient,ack:append(ed25519.PublicKey(nil),ack...),genesisACK:append([]byte(nil),genesisACK...),
 },nil
}
func (e *SuccessorEpoch) valid()bool{
 return e!=nil&&e.binding.Epoch==1&&e.binding.Version==1&&e.recipient!=nil&&len(e.ack)==ed25519.PublicKeySize&&len(e.certificate.Successor)==ed25519.PublicKeySize
}
func (e *SuccessorEpoch) position(sequence uint64,previous string)bool{
 if !e.valid()||sequence<=e.binding.GenesisSequence||!standbyPosition(sequence,previous){return false}
 if sequence==e.binding.GenesisSequence+1{return previous==e.binding.GenesisDigest}
 return true
}
// Until epoch-aware enrollment and legacy fencing exist, the certified node
// identities remain the only eligible roster. Existing nodes may be retired,
// but a retired-at-handover node cannot become active again. No legacy
// escrow can be imported into the successor by a replicated mutation.
func (e *SuccessorEpoch) ledgerOK(l *Ledger)bool{
 if !e.valid()||l==nil||l.Controller!=e.binding.Controller||l.Validate()!=nil||len(l.Nodes)!=len(e.certificate.Roster){return false}
 for _,n:=range e.certificate.Roster{
  got:=l.Node(n.ID)
  if got==nil||!bytes.Equal(got.PublicKey,n.Key)||(n.Retired&&!got.Retired){return false}
 }
 for _,a:=range l.Accounts{if a.Legacy!=nil{return false}}
 return true
}
func (e *SuccessorEpoch) checkpointBody(state []byte,sequence uint64,previous string)successorEpochCheckpointBody{
 return successorEpochCheckpointBody{Purpose:successorEpochCheckpointPurpose,Binding:e.binding,Sequence:sequence,Previous:previous,LedgerSHA:standbyDigest(state),Ledger:state}
}

// SealCheckpoint returns encrypted canonical ledger, signed digest and exact
// ledger hash. The caller must stage this immutable wire before transmission.
// This method alone does not publish an operational mutation.
func (e *SuccessorEpoch) SealCheckpoint(l *Ledger,key ed25519.PrivateKey,sequence uint64,previous string)([]byte,string,string,error){
 if !e.position(sequence,previous)||!e.ledgerOK(l)||len(key)!=ed25519.PrivateKeySize||!bytes.Equal(key.Public().(ed25519.PublicKey),e.certificate.Successor){return nil,"","",errors.New("invalid successor epoch checkpoint source")}
 state,x:=json.Marshal(l);if x!=nil||len(state)>MaxState{return nil,"","",errors.New("invalid successor ledger size")}
 b:=e.checkpointBody(state,sequence,previous)
 body,x:=json.Marshal(b);if x!=nil{return nil,"","",x}
 raw,x:=json.Marshal(standbyEnvelope{Body:body,Signature:ed25519.Sign(key,body)})
 if x!=nil||len(raw)>maxStandbyWire{return nil,"","",errors.New("successor epoch envelope exceeds limit")}
 var out bytes.Buffer
 w,x:=age.Encrypt(&out,e.recipient);if x!=nil{return nil,"","",x}
 if _,x=w.Write(raw);x!=nil{_ = w.Close();return nil,"","",x}
 if x=w.Close();x!=nil||out.Len()>maxStandbyWire{return nil,"","",errors.New("successor epoch ciphertext exceeds limit")}
 return out.Bytes(),standbyDigest(body),b.LedgerSHA,nil
}
func (e *SuccessorEpoch) openCheckpoint(wire []byte,identity *age.X25519Identity,sequence uint64,previous string)(*StandbyCheckpoint,string,error){
 if !e.position(sequence,previous)||identity==nil||identity.Recipient().String()!=e.recipient.String()||len(wire)==0||len(wire)>maxStandbyWire{return nil,"",errors.New("invalid successor epoch checkpoint input")}
 r,x:=age.Decrypt(bytes.NewReader(wire),identity);if x!=nil{return nil,"",errors.New("successor epoch decryption failed")}
 raw,x:=io.ReadAll(io.LimitReader(r,int64(maxStandbyWire)+1))
 var env standbyEnvelope
 var b successorEpochCheckpointBody
 if x!=nil||len(raw)>maxStandbyWire||!standbyCanonical(raw,&env)||!ed25519.Verify(e.certificate.Successor,env.Body,env.Signature)||
  !standbyCanonical(env.Body,&b)||b.Purpose!=successorEpochCheckpointPurpose||b.Binding!=e.binding||b.Sequence!=sequence||b.Previous!=previous||
  len(b.Ledger)>MaxState||b.LedgerSHA!=standbyDigest(b.Ledger){return nil,"",errors.New("successor epoch checkpoint binding mismatch")}
 var l Ledger
 if !standbyCanonical(b.Ledger,&l)||!e.ledgerOK(&l){return nil,"",errors.New("invalid successor epoch ledger")}
 return &StandbyCheckpoint{Sequence:b.Sequence,Digest:standbyDigest(env.Body),Ledger:&l},b.LedgerSHA,nil
}
// The independent replica attests a privacy-preserving commitment to the
// exact eligible grant actions in the acknowledged ledger. Nodes see only
// their individual grant and a hash path, not other accounts or tokens.
func (e *SuccessorEpoch) ackBody(sequence uint64,previous,digest,ledgerSHA,root string)successorEpochACKBody{
 return successorEpochACKBody{Purpose:successorEpochACKPurpose,Binding:e.binding,Sequence:sequence,Previous:previous,Digest:digest,LedgerSHA:ledgerSHA,PermitRoot:root}
}
func (e *SuccessorEpoch) verifiedACK(raw []byte,sequence uint64,previous,digest,ledgerSHA string)(successorEpochACKBody,error){
 var b successorEpochACKBody
 if !e.position(sequence,previous)||!standbyPosition(2,digest)||!standbyPosition(2,ledgerSHA)||
  !verifySuccessorCanonicalSigned(raw,e.ack,4096,&b)||!standbyPosition(2,b.PermitRoot)||b!=e.ackBody(sequence,previous,digest,ledgerSHA,b.PermitRoot){return b,errors.New("invalid successor epoch durable ACK")}
 return b,nil
}
func (e *SuccessorEpoch) VerifyACK(raw []byte,sequence uint64,previous,digest,ledgerSHA string)error{
 _,err:=e.verifiedACK(raw,sequence,previous,digest,ledgerSHA);return err
}
func (e *SuccessorEpoch) verifyLedgerACK(raw []byte,sequence uint64,previous,digest,ledgerSHA string,l *Ledger)error{
 b,err:=e.verifiedACK(raw,sequence,previous,digest,ledgerSHA)
 if err!=nil||!e.ledgerOK(l)||b.PermitRoot!=permitRoot(l){return errors.New("successor epoch ACK does not attest exact grant permits")}
 return nil
}
