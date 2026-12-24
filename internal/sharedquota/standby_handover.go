//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "os"

 "filippo.io/age"
 "golang.org/x/sys/unix"
)

// These are terminal, durable records of a planned handover, not proof of
// provider fencing, node-authority transition, or permission to promote.
const PrimaryStandbyHandoverProposalName = "standby-handover.proposal"
const PrimaryStandbyHandoverReceiptName = "standby-handover.receipt"
const standbyHandoverSealName = "handover-seal.json"
const standbyHandoverProposalPurpose = "rovunet/standby-planned-handover-proposal/v1"
const standbyHandoverSealPurpose = "rovunet/standby-planned-handover-seal/v1"
const maxHandoverProof = 16384

type handoverProposalBody struct {
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Pins standbyPins `json:"pins"`
 Sequence uint64 `json:"sequence"`
 Previous string `json:"previous"`
 Digest string `json:"digest"`
 LedgerSHA string `json:"ledger_sha256"`
 Successor []byte `json:"successor_public_key"`
 Freeze []byte `json:"freeze"`
}
type handoverSealBody struct {
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Pins standbyPins `json:"pins"`
 Sequence uint64 `json:"sequence"`
 Digest string `json:"digest"`
 ProposalSHA string `json:"proposal_sha256"`
 AckSHA string `json:"ack_sha256"`
}
type handoverReceiverRecord struct{
 Proposal []byte `json:"proposal"`
 Seal []byte `json:"seal"`
}

func handoverSign(v any,k ed25519.PrivateKey)([]byte,error){
 if len(k)!=ed25519.PrivateKeySize{return nil,errors.New("invalid handover signer")}
 b,e:=json.Marshal(v);if e!=nil{return nil,e}
 raw,e:=json.Marshal(standbyEnvelope{Body:b,Signature:ed25519.Sign(k,b)})
 if e!=nil||len(raw)>maxHandoverProof{return nil,errors.New("handover proof too large")}
 return raw,nil
}
func handoverVerify(raw []byte,pub ed25519.PublicKey,out any)error{
 var env standbyEnvelope
 if len(raw)==0||len(raw)>maxHandoverProof||len(pub)!=ed25519.PublicKeySize||!standbyCanonical(raw,&env)||
  !ed25519.Verify(pub,env.Body,env.Signature)||!standbyCanonical(env.Body,out){return errors.New("invalid signed handover proof")}
 return nil
}
func parseHandoverProposal(raw []byte,pins standbyPins,old,standby ed25519.PublicKey)(handoverProposalBody,error){
 var b handoverProposalBody
 if handoverVerify(raw,old,&b)!=nil||b.Version!=1||b.Purpose!=standbyHandoverProposalPurpose||b.Pins!=pins||
  !standbyPosition(b.Sequence,b.Previous)||!standbyPosition(2,b.Digest)||!standbyPosition(2,b.LedgerSHA)||
  len(b.Successor)!=ed25519.PublicKeySize||bytes.Equal(b.Successor,old)||bytes.Equal(b.Successor,standby)||
  bytes.Equal(b.Successor,make([]byte,ed25519.PublicKeySize)){
  return b,errors.New("handover proposal pin or position mismatch")
 }
 var f primaryFreezeBody
 if handoverVerify(b.Freeze,old,&f)!=nil||f!=(primaryFreezeBody{Version:1,Purpose:primaryFreezePurpose,Pins:pins,Sequence:b.Sequence,Digest:b.Digest,LedgerSHA:b.LedgerSHA}){
  return b,errors.New("handover requires exact signed planned freeze")
 }
 return b,nil
}
func verifyHandoverAt(raw []byte,pins standbyPins,old,standby ed25519.PublicKey,seq uint64,prev,digest,ledgerSHA string)(handoverProposalBody,error){
 b,e:=parseHandoverProposal(raw,pins,old,standby)
 if e!=nil||b.Sequence!=seq||b.Previous!=prev||b.Digest!=digest||b.LedgerSHA!=ledgerSHA{return b,errors.New("handover proposal is not the committed checkpoint")}
 return b,nil
}
func independentHandoverSuccessor(l *Ledger,pub []byte)bool{
 if l==nil{return false}
 for _,n:=range l.Nodes{if bytes.Equal(n.PublicKey,pub){return false}}
 return true
}
func sealPayload(proposal,ack []byte,b handoverProposalBody)handoverSealBody{
 return handoverSealBody{Version:1,Purpose:standbyHandoverSealPurpose,Pins:b.Pins,Sequence:b.Sequence,Digest:b.Digest,ProposalSHA:standbyDigest(proposal),AckSHA:standbyDigest(ack)}
}
func verifyHandoverSeal(proposal,ack,seal []byte,b handoverProposalBody,standby ed25519.PublicKey)error{
 var body handoverSealBody
 if handoverVerify(seal,standby,&body)!=nil||body!=sealPayload(proposal,ack,b){return errors.New("invalid or mismatched terminal handover seal")}
 return nil
}

// Any marker, even a corrupt/symlinked one, bars the old receiver's ACCEPT
// and initialization. Read-only inspection is never a source of authority.
func requireUnsealedStandby(f *os.File)error{
 var st unix.Stat_t
 for _,name:=range []string{standbyHandoverSealName,standbySuccessorPrepareName}{
  if e:=unix.Fstatat(int(f.Fd()),name,&st,unix.AT_SYMLINK_NOFOLLOW);!errors.Is(e,unix.ENOENT){return errors.New("standby checkpoint intake is terminally sealed")}
 }
 return nil
}

// SealStandbyHandover accepts exactly one successor proposal bound to the
// current highwater and signed freeze. Durability precedes response. Retries
// of the exact proposal return the same seal; conflicts never replace it.
func SealStandbyHandover(dir string,old ed25519.PublicKey,identity *age.X25519Identity,ackKey ed25519.PrivateKey,proposal []byte)([]byte,error){
 if identity==nil||len(ackKey)!=ed25519.PrivateKeySize{return nil,errors.New("standby identity unavailable")}
 standby:=ackKey.Public().(ed25519.PublicKey)
 pins,e:=makeStandbyPins(old,identity.Recipient(),standby);if e!=nil{return nil,e}
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,e};defer f.Close()
 if _,e=readStandbyFile(f,standbyPendingName);!errors.Is(e,unix.ENOENT){return nil,errors.New("standby pending recovery required")}
 r,cp,e:=loadStandbyRecord(f,standbyStateName,pins,old,identity,standby)
 if e!=nil||cp==nil{return nil,errors.New("no committed handover checkpoint")}
 ledger,e:=json.Marshal(cp.Ledger);if e!=nil{return nil,e}
 b,e:=verifyHandoverAt(proposal,pins,old,standby,r.Sequence,r.Previous,r.Digest,standbyDigest(ledger));if e!=nil{return nil,e}
 if !independentHandoverSuccessor(cp.Ledger,b.Successor){return nil,errors.New("successor key duplicates an enrolled node identity")}
 seal,e:=handoverSign(sealPayload(proposal,r.ACK,b),ackKey);if e!=nil{return nil,e}
 record,e:=json.Marshal(handoverReceiverRecord{Proposal:proposal,Seal:seal});if e!=nil{return nil,e}
 existing,e:=readStandbyFileLimit(f,standbyHandoverSealName,2*maxHandoverProof*2)
 if e==nil{
  if !bytes.Equal(existing,record){return nil,errors.New("different or corrupt terminal handover seal")}
  if e=f.Sync();e!=nil{return nil,e}
  return seal,nil
 }else if !errors.Is(e,unix.ENOENT){return nil,e}
 if e=requireUnsealedStandby(f);e!=nil{return nil,e}
 if e=publishStandbyRaw(f,standbyHandoverSealName,record,false);e!=nil{return nil,e}
 return seal,nil
}

// Verify a receiver's durable terminal proof against the exact previously
// acknowledged checkpoint. This is intentionally not an activation API.
func (p PrimaryReplica) Handover(ctx context.Context,dir string,successor ed25519.PublicKey)([]byte,error){
 a,e:=p.open(dir);if e!=nil{return nil,e};defer a.close()
 h,e:=p.committedHead(a);if e!=nil{return nil,e}
 frozen,e:=primaryFrozen(a,h);if e!=nil||!frozen{return nil,errors.New("handover requires committed planned freeze")}
 _,ack,e:=p.readHead(a);if e!=nil{return nil,e}
 freeze,e:=readStandbyFileLimit(a.manager,PrimaryStandbyFreezeName,maxHandoverProof);if e!=nil{return nil,e}
 proposal,e:=handoverSign(handoverProposalBody{Version:1,Purpose:standbyHandoverProposalPurpose,Pins:a.pins,Sequence:h.Sequence,Previous:h.Previous,Digest:h.Digest,LedgerSHA:h.LedgerSHA,Successor:successor,Freeze:freeze},p.Controller)
 if e!=nil{return nil,e}
 b,e:=verifyHandoverAt(proposal,a.pins,a.pub,p.Standby,h.Sequence,h.Previous,h.Digest,h.LedgerSHA);if e!=nil{return nil,e}
 if !independentHandoverSuccessor(a.localLedger,b.Successor){return nil,errors.New("successor key duplicates an enrolled node identity")}
 retained,e:=readStandbyFileLimit(a.manager,PrimaryStandbyHandoverProposalName,maxHandoverProof)
 if e==nil{
  if !bytes.Equal(retained,proposal){return nil,errors.New("different successor or corrupt retained proposal")}
  if e=a.manager.Sync();e!=nil{return nil,e}
 }else if errors.Is(e,unix.ENOENT){
  // Do not recreate missing proposal if a purported receipt already exists.
  var st unix.Stat_t
  if e=unix.Fstatat(int(a.manager.Fd()),PrimaryStandbyHandoverReceiptName,&st,unix.AT_SYMLINK_NOFOLLOW);!errors.Is(e,unix.ENOENT){return nil,errors.New("orphaned handover receipt")}
  if e=publishStandbyRaw(a.manager,PrimaryStandbyHandoverProposalName,proposal,false);e!=nil{return nil,e}
 }else{return nil,e}
 receipt,e:=readStandbyFileLimit(a.manager,PrimaryStandbyHandoverReceiptName,maxHandoverProof)
 if e==nil{
  if e=verifyHandoverSeal(proposal,ack,receipt,b,p.Standby);e!=nil{return nil,e}
  if e=a.manager.Sync();e!=nil{return nil,e}
  return receipt,nil
 }else if !errors.Is(e,unix.ENOENT){return nil,e}
 if p.DeliverHandover==nil||ctx.Err()!=nil{return nil,errors.New("handover delivery unavailable; retained proposal")}
 receipt,e=p.DeliverHandover(ctx,proposal)
 if e!=nil||verifyHandoverSeal(proposal,ack,receipt,b,p.Standby)!=nil{return nil,errors.New("terminal standby seal unavailable; retry exact proposal")}
 if e=publishStandbyRaw(a.manager,PrimaryStandbyHandoverReceiptName,receipt,false);e!=nil{return nil,e}
 return receipt,nil
}

// Authenticate local progress only. Missing or altered proof material never
// reports a sealed handover. The primary remains frozen in either case.
func (p PrimaryReplica) handoverPosition(a *primaryAccess,h primaryHeadBody)(prepared,sealed bool,e error){
 proposal,e:=readStandbyFileLimit(a.manager,PrimaryStandbyHandoverProposalName,maxHandoverProof)
 receipt,re:=readStandbyFileLimit(a.manager,PrimaryStandbyHandoverReceiptName,maxHandoverProof)
 if errors.Is(e,unix.ENOENT)&&errors.Is(re,unix.ENOENT){return false,false,nil}
 if e!=nil{return false,false,errors.New("handover proposal missing or unsafe")}
 frozen,e:=primaryFrozen(a,h);if e!=nil||!frozen{return false,false,errors.New("handover freeze missing or invalid")}
 b,e:=verifyHandoverAt(proposal,a.pins,a.pub,p.Standby,h.Sequence,h.Previous,h.Digest,h.LedgerSHA);if e!=nil{return false,false,e}
 if !independentHandoverSuccessor(a.localLedger,b.Successor){return false,false,errors.New("successor key duplicates an enrolled node identity")}
 if errors.Is(re,unix.ENOENT){return true,false,nil}
 if re!=nil{return true,false,re}
 _,ack,e:=p.readHead(a);if e!=nil{return true,false,e}
 if e=verifyHandoverSeal(proposal,ack,receipt,b,p.Standby);e!=nil{return true,false,e}
 return true,true,nil
}
