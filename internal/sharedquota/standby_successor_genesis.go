//go:build linux

package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "io"
 "os"
 "time"

 "filippo.io/age"
 "golang.org/x/sys/unix"
)

// A successor genesis initializes a NEW replica of the exact terminal ledger.
// It changes neither the account/ledger identity nor the old terminal store.
// It is not a runtime promotion, and cannot authorize ordinary node commands.
const successorGenesisName = "successor-genesis.v1"
const successorGenesisPurpose = "rovunet/standby-successor-genesis/v1"
const successorGenesisACKPurpose = "rovunet/standby-successor-genesis-ack/v1"

type successorGenesisBody struct {
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Epoch int `json:"epoch"`
 Controller string `json:"logical_controller"`
 Pins standbyPins `json:"pins"`
 CertificateSHA string `json:"certificate_sha256"`
 Sequence uint64 `json:"sequence"`
 Previous string `json:"previous"`
 LedgerSHA string `json:"ledger_sha256"`
 Ledger []byte `json:"ledger"`
 Issued int64 `json:"issued"`
 Evidence map[string]NodePreparedEvidence `json:"node_preparations"`
}
type successorGenesisACK struct {
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Epoch int `json:"epoch"`
 Controller string `json:"logical_controller"`
 Pins standbyPins `json:"pins"`
 CertificateSHA string `json:"certificate_sha256"`
 Sequence uint64 `json:"sequence"`
 Previous string `json:"previous"`
 Digest string `json:"digest"`
}
type successorGenesisRecord struct {
 Version int `json:"version"`
 Wire []byte `json:"wire"`
 ACK []byte `json:"ack"`
}

// Do not reuse the old recipient or ACK identity, the successor signer,
// the old controller or any node identity as the independent new ACK pin.
func successorGenesisPins(proof HandoverProof, old ed25519.PublicKey, cert []byte, recipient *age.X25519Recipient, ack ed25519.PublicKey)(successorCertificate,standbyPins,error){
 c,e:=verifySuccessorCertificate(cert,proof,old)
 if e!=nil{return c,standbyPins{},e}
 prior,e:=verifyHandoverProof(proof,old)
 if e!=nil{return c,standbyPins{},e}
 pins,e:=makeStandbyPins(ed25519.PublicKey(c.Successor),recipient,ack)
 if e!=nil{return c,pins,e}
 if c.Sequence==^uint64(0)||pins.Recipient==prior.Pins.Recipient||pins.Standby==prior.Pins.Standby||bytes.Equal(ack,old){
  return c,pins,errors.New("successor replica requires distinct pins and available sequence")
 }
 for _,n:=range c.Roster{
  if bytes.Equal(ack,n.Key){return c,pins,errors.New("node key cannot acknowledge successor checkpoints")}
 }
 return c,pins,nil
}

func SealSuccessorGenesis(l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,evidence map[string]NodePreparedEvidence,successor ed25519.PrivateKey,recipient *age.X25519Recipient,ack ed25519.PublicKey,now time.Time)([]byte,string,error){
 c,pins,e:=successorGenesisPins(proof,old,cert,recipient,ack)
 if e!=nil{return nil,"",e}
 if len(successor)!=ed25519.PrivateKeySize||!bytes.Equal(successor.Public().(ed25519.PublicKey),c.Successor)||now.Unix()<=0||
  VerifyAllNodePreparations(l,proof,old,cert,evidence,now)!=nil{return nil,"",errors.New("exact terminal ledger and current preparations required")}
 state,e:=json.Marshal(l)
 if e!=nil||len(state)>MaxState||standbyDigest(state)!=c.LedgerSHA{return nil,"",errors.New("invalid successor ledger")}
 body,e:=json.Marshal(successorGenesisBody{
  Version:1,Purpose:successorGenesisPurpose,Epoch:1,Controller:c.Controller,Pins:pins,CertificateSHA:standbyDigest(cert),
  Sequence:c.Sequence+1,Previous:c.Digest,LedgerSHA:c.LedgerSHA,Ledger:state,Issued:now.Unix(),Evidence:evidence,
 })
 if e!=nil||len(body)>maxStandbyWire{return nil,"",errors.New("successor genesis body exceeds limit")}
 raw,e:=json.Marshal(standbyEnvelope{Body:body,Signature:ed25519.Sign(successor,body)})
 if e!=nil||len(raw)>maxStandbyWire{return nil,"",errors.New("successor genesis envelope exceeds limit")}
 var out bytes.Buffer
 w,e:=age.Encrypt(&out,recipient);if e!=nil{return nil,"",e}
 if _,e=w.Write(raw);e!=nil{_ = w.Close();return nil,"",e}
 if e=w.Close();e!=nil||out.Len()>maxStandbyWire{return nil,"",errors.New("successor genesis ciphertext exceeds limit")}
 return out.Bytes(),standbyDigest(body),nil
}

// Historical verification at the signed issuance time is needed to read the
// durable record after restart. A NEW acceptance separately checks freshness
// against the receiver's current clock; retry never creates a different body.
func openSuccessorGenesis(wire []byte,proof HandoverProof,old ed25519.PublicKey,cert []byte,identity *age.X25519Identity,ack ed25519.PublicKey)(*StandbyCheckpoint,successorGenesisBody,error){
 var b successorGenesisBody
 if identity==nil||len(wire)==0||len(wire)>maxStandbyWire{return nil,b,errors.New("invalid successor genesis input")}
 c,pins,e:=successorGenesisPins(proof,old,cert,identity.Recipient(),ack);if e!=nil{return nil,b,e}
 r,e:=age.Decrypt(bytes.NewReader(wire),identity);if e!=nil{return nil,b,errors.New("successor genesis decryption failed")}
 raw,e:=io.ReadAll(io.LimitReader(r,int64(maxStandbyWire)+1))
 var env standbyEnvelope
 if e!=nil||len(raw)>maxStandbyWire||!standbyCanonical(raw,&env)||!ed25519.Verify(c.Successor,env.Body,env.Signature)||
  !standbyCanonical(env.Body,&b)||b.Version!=1||b.Purpose!=successorGenesisPurpose||b.Epoch!=1||
  b.Controller!=c.Controller||b.Pins!=pins||b.CertificateSHA!=standbyDigest(cert)||b.Sequence!=c.Sequence+1||b.Previous!=c.Digest||
  b.Issued<=0||len(b.Ledger)>MaxState||b.LedgerSHA!=c.LedgerSHA||standbyDigest(b.Ledger)!=c.LedgerSHA{
  return nil,b,errors.New("successor genesis identity, anchor or signature mismatch")
 }
 var l Ledger
 if !standbyCanonical(b.Ledger,&l)||VerifyAllNodePreparations(&l,proof,old,cert,b.Evidence,time.Unix(b.Issued,0))!=nil{
  return nil,b,errors.New("invalid successor genesis ledger or preparations")
 }
 return &StandbyCheckpoint{Sequence:b.Sequence,Digest:standbyDigest(env.Body),Ledger:&l},b,nil
}

func successorGenesisACKFor(c successorCertificate,pins standbyPins,cert []byte,digest string)successorGenesisACK{
 return successorGenesisACK{Version:1,Purpose:successorGenesisACKPurpose,Epoch:1,Controller:c.Controller,Pins:pins,
  CertificateSHA:standbyDigest(cert),Sequence:c.Sequence+1,Previous:c.Digest,Digest:digest}
}

// The digest is the exact body digest returned by SealSuccessorGenesis.
// An ACK from the old epoch, or for a different certificate/pin pair, cannot
// satisfy this gate even when the ledger bytes happen to be identical.
func VerifySuccessorGenesisACK(raw []byte,proof HandoverProof,old ed25519.PublicKey,cert []byte,recipient *age.X25519Recipient,ack ed25519.PublicKey,digest string)error{
 c,pins,e:=successorGenesisPins(proof,old,cert,recipient,ack)
 if e!=nil{return e}
 var a successorGenesisACK
 if !standbyPosition(2,digest)||!verifySuccessorCanonicalSigned(raw,ack,4096,&a)||a!=successorGenesisACKFor(c,pins,cert,digest){
  return errors.New("invalid successor genesis durable ACK")
 }
 return nil
}

func readSuccessorGenesisLocked(f *os.File,proof HandoverProof,old ed25519.PublicKey,cert []byte,identity *age.X25519Identity,ack ed25519.PublicKey)(*StandbyCheckpoint,[]byte,error){
 raw,e:=readStandbyFile(f,successorGenesisName);if e!=nil{return nil,nil,e}
 var rec successorGenesisRecord
 if !standbyCanonical(raw,&rec)||rec.Version!=1{return nil,nil,errors.New("corrupt successor genesis")}
 cp,_,e:=openSuccessorGenesis(rec.Wire,proof,old,cert,identity,ack)
 if e!=nil{return nil,nil,e}
 if e=VerifySuccessorGenesisACK(rec.ACK,proof,old,cert,identity.Recipient(),ack,cp.Digest);e!=nil{return nil,nil,e}
 if e=f.Sync();e!=nil{return nil,nil,e}
 return cp,rec.ACK,nil
}

// AcceptSuccessorGenesis uses a dedicated empty private directory, not the
// old standby or operational manager. Wire and ACK are one durable record.
// No new sequence or replacement is accepted; only the exact signed body
// may recover a lost response, including after the challenge expires.
func AcceptSuccessorGenesis(dir string,wire []byte,proof HandoverProof,old ed25519.PublicKey,cert []byte,identity *age.X25519Identity,ackKey ed25519.PrivateKey,now time.Time)([]byte,error){
 if identity==nil||len(ackKey)!=ed25519.PrivateKeySize{return nil,errors.New("missing independent replica identity")}
 ack:=ackKey.Public().(ed25519.PublicKey)
 cp,b,e:=openSuccessorGenesis(wire,proof,old,cert,identity,ack);if e!=nil{return nil,e}
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,e};defer f.Close()
 prior,receipt,e:=readSuccessorGenesisLocked(f,proof,old,cert,identity,ack)
 if e==nil{
  if prior.Digest!=cp.Digest{return nil,errors.New("different successor genesis already committed")}
  return receipt,nil
 }
 if !errors.Is(e,unix.ENOENT){return nil,e}
 names,e:=f.Readdirnames(-1);if e!=nil{return nil,e}
 for _,name:=range names{if !standbyOrphan(name){return nil,errors.New("successor replica directory contains foreign state")}}
 if !freshSuccessorChallenge(b.Issued,now)||VerifyAllNodePreparations(cp.Ledger,proof,old,cert,b.Evidence,now)!=nil{
  return nil,errors.New("stale successor genesis or node preparation")
 }
 c,pins,e:=successorGenesisPins(proof,old,cert,identity.Recipient(),ack);if e!=nil{return nil,e}
 receipt,e=Sign(successorGenesisACKFor(c,pins,cert,cp.Digest),ackKey);if e!=nil{return nil,e}
 raw,e:=json.Marshal(successorGenesisRecord{Version:1,Wire:wire,ACK:receipt});if e!=nil{return nil,e}
 if e=publishStandbyRaw(f,successorGenesisName,raw,false);e!=nil{return nil,e}
 return receipt,nil
}

// ReadSuccessorGenesis returns only an authenticated replica snapshot.
// It never writes manager.key, initializes an operational ledger or grants.
func ReadSuccessorGenesis(dir string,proof HandoverProof,old ed25519.PublicKey,cert []byte,identity *age.X25519Identity,ack ed25519.PublicKey)(*StandbyCheckpoint,[]byte,error){
 if identity==nil{return nil,nil,errors.New("missing replica identity")}
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,nil,e};defer f.Close()
 return readSuccessorGenesisLocked(f,proof,old,cert,identity,ack)
}


// The candidate retains a verified ACK under its own signature before any
// future operational import. This marker is separate from the receiver's
// encrypted replica and is never a manager key or an active ledger.
const successorBootstrapName = "successor-bootstrap.v1"
const successorBootstrapPurpose = "rovunet/standby-successor-bootstrap/v1"
type successorBootstrapBody struct {
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Genesis successorGenesisACK `json:"genesis"`
 LedgerSHA string `json:"ledger_sha256"`
 ACK []byte `json:"ack"`
}
func successorBootstrapExpected(l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,recipient *age.X25519Recipient,ack ed25519.PublicKey,digest string,receipt []byte)(successorBootstrapBody,ed25519.PublicKey,error){
 var b successorBootstrapBody
 c,pins,e:=successorGenesisPins(proof,old,cert,recipient,ack);if e!=nil{return b,nil,e}
 if l==nil||l.Validate()!=nil||l.Controller!=c.Controller{return b,nil,errors.New("invalid candidate bootstrap ledger")}
 raw,e:=json.Marshal(l)
 if e!=nil||len(raw)>MaxState||standbyDigest(raw)!=c.LedgerSHA{return b,nil,errors.New("candidate ledger differs from terminal certificate")}
 if e=VerifySuccessorGenesisACK(receipt,proof,old,cert,recipient,ack,digest);e!=nil{return b,nil,e}
 return successorBootstrapBody{Version:1,Purpose:successorBootstrapPurpose,Genesis:successorGenesisACKFor(c,pins,cert,digest),LedgerSHA:c.LedgerSHA,ACK:receipt},ed25519.PublicKey(c.Successor),nil
}

// RecordSuccessorBootstrapACK durably pins the exact acknowledged genesis
// and local ledger bytes in an empty private candidate staging directory.
// An identical retry is allowed; a different ACK or foreign state is not.
func RecordSuccessorBootstrapACK(dir string,l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,successor ed25519.PrivateKey,recipient *age.X25519Recipient,ack ed25519.PublicKey,digest string,receipt []byte)error{
 b,pub,e:=successorBootstrapExpected(l,proof,old,cert,recipient,ack,digest,receipt);if e!=nil{return e}
 if len(successor)!=ed25519.PrivateKeySize||!bytes.Equal(successor.Public().(ed25519.PublicKey),pub){return errors.New("candidate bootstrap signer mismatch")}
 raw,e:=Sign(b,successor);if e!=nil{return e}
 f,e:=lockStandbyStore(dir);if e!=nil{return e};defer f.Close()
 prior,e:=readStandbyFileLimit(f,successorBootstrapName,8192)
 if e==nil{
  if !bytes.Equal(raw,prior){return errors.New("conflicting or corrupt candidate bootstrap")}
  return f.Sync()
 }
 if !errors.Is(e,unix.ENOENT){return e}
 names,e:=f.Readdirnames(-1);if e!=nil{return e}
 for _,name:=range names{if !standbyOrphan(name){return errors.New("candidate bootstrap directory contains foreign state")}}
 return publishStandbyRaw(f,successorBootstrapName,raw,false)
}

// VerifySuccessorBootstrapACK reads the durable candidate marker and
// verifies both independent signatures and the unchanged terminal ledger.
// It is a read-only prerequisite for later replicated writer initialization.
func VerifySuccessorBootstrapACK(dir string,l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,recipient *age.X25519Recipient,ack ed25519.PublicKey,digest string)error{
 _,e:=ReadSuccessorBootstrapACK(dir,l,proof,old,cert,recipient,ack,digest)
 return e
}

// Return only the independently verified public receipt, never ledger bytes.
func ReadSuccessorBootstrapACK(dir string,l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,recipient *age.X25519Recipient,ack ed25519.PublicKey,digest string)([]byte,error){
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,e};defer f.Close()
 raw,e:=readStandbyFileLimit(f,successorBootstrapName,8192);if e!=nil{return nil,e}
 c,e:=verifySuccessorCertificate(cert,proof,old);if e!=nil{return nil,e}
 var b successorBootstrapBody
 if !verifySuccessorCanonicalSigned(raw,c.Successor,8192,&b){return nil,errors.New("invalid candidate bootstrap signature")}
 expected,_,e:=successorBootstrapExpected(l,proof,old,cert,recipient,ack,digest,b.ACK);if e!=nil{return nil,e}
 got,e:=json.Marshal(b);if e!=nil{return nil,e}
 want,e:=json.Marshal(expected);if e!=nil||!bytes.Equal(got,want){return nil,errors.New("candidate bootstrap binding mismatch")}
 if e=f.Sync();e!=nil{return nil,e}
 return append([]byte(nil),b.ACK...),nil
}
