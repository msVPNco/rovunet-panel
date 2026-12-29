//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "os"

 "golang.org/x/sys/unix"
)

const successorJournalHeadName = "epoch-head.v1"
const successorJournalPendingName = "epoch-pending.v1"
const successorJournalHeadPurpose = "rovunet/standby-successor-epoch-head/v1"
const successorJournalPendingPurpose = "rovunet/standby-successor-epoch-pending/v1"

type SuccessorEpochDelivery func(context.Context,uint64,string,string,string,[]byte)([]byte,error)

// SuccessorEpochJournal is a PRIVATE STAGING transaction journal. It does
// not import manager.key, write ledger.json, issue requests or serve feeds.
// Future operational gates must use it for all mutations and enforce local
// single-writer authority and node epoch activation separately.
type SuccessorEpochJournal struct {
 Epoch *SuccessorEpoch
 Signer ed25519.PrivateKey
 Deliver SuccessorEpochDelivery
}
type successorJournalHead struct {
 Purpose string `json:"purpose"`
 Binding successorEpochBinding `json:"binding"`
 Sequence uint64 `json:"sequence"`
 Previous string `json:"previous"`
 Digest string `json:"digest"`
 LedgerSHA string `json:"ledger_sha256"`
}
type successorJournalHeadRecord struct {
 Manifest []byte `json:"manifest"`
 Ledger json.RawMessage `json:"ledger"`
 ACK []byte `json:"ack"`
}
type successorJournalPending struct {
 Purpose string `json:"purpose"`
 Binding successorEpochBinding `json:"binding"`
 Sequence uint64 `json:"sequence"`
 Previous string `json:"previous"`
 Digest string `json:"digest"`
 BeforeSHA string `json:"before_sha256"`
 LedgerSHA string `json:"ledger_sha256"`
 WireSHA string `json:"wire_sha256"`
}
type successorJournalPendingRecord struct {
 Manifest []byte `json:"manifest"`
 Ledger json.RawMessage `json:"ledger"`
 Wire []byte `json:"wire"`
}
func (j SuccessorEpochJournal) valid()bool{
 return j.Epoch.valid()&&len(j.Signer)==ed25519.PrivateKeySize&&bytes.Equal(j.Signer.Public().(ed25519.PublicKey),j.Epoch.certificate.Successor)
}
func (j SuccessorEpochJournal) checkpointDigest(state []byte,seq uint64,prev string)string{
 raw,x:=json.Marshal(j.Epoch.checkpointBody(state,seq,prev));if x!=nil{return ""}
 return standbyDigest(raw)
}
func (j SuccessorEpochJournal) readHead(f *os.File)(successorJournalHead,*Ledger,[]byte,error){
 var h successorJournalHead
 raw,x:=readStandbyFile(f,successorJournalHeadName);if x!=nil{return h,nil,nil,x}
 var rec successorJournalHeadRecord
 var l Ledger
 e:=j.Epoch
 if !standbyCanonical(raw,&rec)||!verifySuccessorCanonicalSigned(rec.Manifest,e.certificate.Successor,8192,&h)||h.Purpose!=successorJournalHeadPurpose||h.Binding!=e.binding||
  len(rec.Ledger)>MaxState||h.LedgerSHA!=standbyDigest(rec.Ledger)||!standbyCanonical(rec.Ledger,&l)||!e.ledgerOK(&l){return h,nil,nil,errors.New("invalid successor journal head")}
 if h.Sequence==e.binding.GenesisSequence{
  if h.Previous!=e.certificate.Digest||h.Digest!=e.binding.GenesisDigest||h.LedgerSHA!=e.certificate.LedgerSHA||!bytes.Equal(rec.ACK,e.genesisACK){return h,nil,nil,errors.New("invalid successor journal genesis")}
 }else if j.checkpointDigest(rec.Ledger,h.Sequence,h.Previous)!=h.Digest||e.verifyLedgerACK(rec.ACK,h.Sequence,h.Previous,h.Digest,h.LedgerSHA,&l)!=nil{return h,nil,nil,errors.New("unverified successor journal head ACK")}
 return h,&l,rec.ACK,nil
}
func (j SuccessorEpochJournal) readPending(f *os.File)(*successorJournalPendingRecord,successorJournalPending,error){
 var b successorJournalPending
 raw,x:=readStandbyFile(f,successorJournalPendingName)
 if errors.Is(x,unix.ENOENT){return nil,b,nil}
 if x!=nil{return nil,b,x}
 var r successorJournalPendingRecord
 var l Ledger
 e:=j.Epoch
 if !standbyCanonical(raw,&r)||!verifySuccessorCanonicalSigned(r.Manifest,e.certificate.Successor,8192,&b)||b.Purpose!=successorJournalPendingPurpose||b.Binding!=e.binding||
  !e.position(b.Sequence,b.Previous)||!standbyPosition(2,b.BeforeSHA)||len(r.Ledger)>MaxState||b.LedgerSHA!=standbyDigest(r.Ledger)||
  len(r.Wire)==0||len(r.Wire)>maxStandbyWire||b.WireSHA!=standbyDigest(r.Wire)||!standbyCanonical(r.Ledger,&l)||!e.ledgerOK(&l)||
  j.checkpointDigest(r.Ledger,b.Sequence,b.Previous)!=b.Digest{return nil,b,errors.New("corrupt successor journal pending")}
 return &r,b,nil
}
func (j SuccessorEpochJournal) writeHead(f *os.File,h successorJournalHead,ledger,ack []byte,replace bool)error{
 manifest,x:=Sign(h,j.Signer);if x!=nil{return x}
 raw,x:=json.Marshal(successorJournalHeadRecord{Manifest:manifest,Ledger:ledger,ACK:ack});if x!=nil{return x}
 return publishStandbyRaw(f,successorJournalHeadName,raw,replace)
}

// Init requires the independent candidate bootstrap marker and byte-exact
// terminal ledger. It cannot reset an existing or partially populated journal.
func (j SuccessorEpochJournal) Init(dir,bootstrapDir string,l *Ledger)error{
 if !j.valid()||!j.Epoch.ledgerOK(l){return errors.New("invalid successor journal identity or ledger")}
 e:=j.Epoch
 state,x:=json.Marshal(l);if x!=nil||len(state)>MaxState||standbyDigest(state)!=e.certificate.LedgerSHA{return errors.New("successor journal initialization differs from terminal ledger")}
 f,x:=lockStandbyStore(bootstrapDir);if x!=nil{return x}
 raw,x:=readStandbyFileLimit(f,successorBootstrapName,8192);if x==nil{x=f.Sync()};f.Close();if x!=nil{return x}
 var b successorBootstrapBody
 expected:=successorBootstrapBody{Version:1,Purpose:successorBootstrapPurpose,Genesis:successorGenesisACK{Version:1,Purpose:successorGenesisACKPurpose,Epoch:1,Controller:e.binding.Controller,Pins:e.binding.Pins,CertificateSHA:e.binding.CertificateSHA,Sequence:e.binding.GenesisSequence,Previous:e.certificate.Digest,Digest:e.binding.GenesisDigest},LedgerSHA:e.certificate.LedgerSHA,ACK:e.genesisACK}
 want,x:=json.Marshal(expected);if x!=nil{return x}
 if !verifySuccessorCanonicalSigned(raw,e.certificate.Successor,8192,&b){return errors.New("invalid successor bootstrap marker")}
 got,x:=json.Marshal(b);if x!=nil||!bytes.Equal(want,got){return errors.New("successor bootstrap marker differs from epoch")}
 f,x=lockStandbyStore(dir);if x!=nil{return x};defer f.Close()
 if r,_,x:=j.readPending(f);x!=nil||r!=nil{return errors.New("successor journal recovery required")}
 h,_,_,x:=j.readHead(f)
 if x==nil{
  if h.Sequence!=e.binding.GenesisSequence||h.Digest!=e.binding.GenesisDigest{return errors.New("successor journal already advanced")}
  return f.Sync()
 }
 if !errors.Is(x,unix.ENOENT){return x}
 names,x:=f.Readdirnames(-1);if x!=nil{return x}
 for _,name:=range names{if !standbyOrphan(name){return errors.New("successor journal directory contains foreign state")}}
 h=successorJournalHead{Purpose:successorJournalHeadPurpose,Binding:e.binding,Sequence:e.binding.GenesisSequence,Previous:e.certificate.Digest,Digest:e.binding.GenesisDigest,LedgerSHA:e.certificate.LedgerSHA}
 return j.writeHead(f,h,state,e.genesisACK,false)
}
func (j SuccessorEpochJournal) resume(ctx context.Context,f *os.File,h successorJournalHead,l *Ledger,r *successorJournalPendingRecord,b successorJournalPending)error{
 if h.Sequence==b.Sequence{
  if h.Digest!=b.Digest||h.Previous!=b.Previous||h.LedgerSHA!=b.LedgerSHA{return errors.New("successor journal committed transaction mismatch")}
 }else{
  var next Ledger
  if h.Sequence==^uint64(0)||b.Sequence!=h.Sequence+1||b.Previous!=h.Digest||b.BeforeSHA!=h.LedgerSHA||
   !standbyCanonical(r.Ledger,&next)||!successorEpochTransitionOK(l,&next){return errors.New("successor journal CAS conflict")}
  if j.Deliver==nil||ctx.Err()!=nil{return errors.New("successor journal delivery unavailable; pending retained")}
  if x:=f.Sync();x!=nil{return x}
  ack,x:=j.Deliver(ctx,b.Sequence,b.Previous,b.Digest,b.LedgerSHA,r.Wire)
  if x!=nil||j.Epoch.verifyLedgerACK(ack,b.Sequence,b.Previous,b.Digest,b.LedgerSHA,&next)!=nil{return errors.New("successor journal ACK unavailable; pending retained")}
  h=successorJournalHead{Purpose:successorJournalHeadPurpose,Binding:j.Epoch.binding,Sequence:b.Sequence,Previous:b.Previous,Digest:b.Digest,LedgerSHA:b.LedgerSHA}
  if x=j.writeHead(f,h,r.Ledger,ack,true);x!=nil{return x}
 }
 if x:=f.Sync();x!=nil{return x}
 if x:=unix.Unlinkat(int(f.Fd()),successorJournalPendingName,0);x!=nil{return x}
 return f.Sync()
}

// Recover retries exactly the durable candidate, including if the remote
// acknowledged it before a process crash. Never stage a different mutation.
func (j SuccessorEpochJournal) Recover(ctx context.Context,dir string)error{
 if !j.valid(){return errors.New("invalid successor journal identity")}
 f,x:=lockStandbyStore(dir);if x!=nil{return x};defer f.Close()
 h,l,_,x:=j.readHead(f);if x!=nil{return x}
 r,b,x:=j.readPending(f);if x!=nil{return x}
 if r==nil{return f.Sync()}
 return j.resume(ctx,f,h,l,r,b)
}
func (j SuccessorEpochJournal) Commit(ctx context.Context,dir string,before,next *Ledger)error{
 if !j.valid()||!j.Epoch.ledgerOK(before)||!j.Epoch.ledgerOK(next)||!successorEpochTransitionOK(before,next){return errors.New("invalid successor journal mutation")}
 f,x:=lockStandbyStore(dir);if x!=nil{return x};defer f.Close()
 h,l,_,x:=j.readHead(f);if x!=nil{return x}
 if r,_,x:=j.readPending(f);x!=nil||r!=nil{return errors.New("successor journal recovery required")}
 old,x:=json.Marshal(before);if x!=nil||len(old)>MaxState||standbyDigest(old)!=h.LedgerSHA||h.Sequence==^uint64(0){return errors.New("stale successor journal mutation")}
 if x=ctx.Err();x!=nil{return x}
 state,x:=json.Marshal(next);if x!=nil||len(state)>MaxState{return errors.New("invalid successor journal candidate")}
 wire,digest,ledgerSHA,x:=j.Epoch.SealCheckpoint(next,j.Signer,h.Sequence+1,h.Digest);if x!=nil{return x}
 if standbyDigest(state)!=ledgerSHA||j.checkpointDigest(state,h.Sequence+1,h.Digest)!=digest{return errors.New("successor journal candidate changed during seal")}
 b:=successorJournalPending{Purpose:successorJournalPendingPurpose,Binding:j.Epoch.binding,Sequence:h.Sequence+1,Previous:h.Digest,Digest:digest,BeforeSHA:h.LedgerSHA,LedgerSHA:ledgerSHA,WireSHA:standbyDigest(wire)}
 manifest,x:=Sign(b,j.Signer);if x!=nil{return x}
 r:=successorJournalPendingRecord{Manifest:manifest,Ledger:state,Wire:wire}
 raw,x:=json.Marshal(r);if x!=nil{return x}
 if x=publishStandbyRaw(f,successorJournalPendingName,raw,false);x!=nil{return x}
 return j.resume(ctx,f,h,l,&r,b)
}
// ReadCommitted is a read of staging data only, unavailable during pending
// reconciliation. The future runtime must separately enforce epoch authority.
func (j SuccessorEpochJournal) ReadCommitted(dir string)(*StandbyCheckpoint,error){
 if !j.valid(){return nil,errors.New("invalid successor journal identity")}
 f,x:=lockStandbyStore(dir);if x!=nil{return nil,x};defer f.Close()
 h,l,_,x:=j.readHead(f);if x!=nil{return nil,x}
 if r,_,x:=j.readPending(f);x!=nil||r!=nil{return nil,errors.New("successor journal recovery required")}
 if x=f.Sync();x!=nil{return nil,x}
 return &StandbyCheckpoint{Sequence:h.Sequence,Digest:h.Digest,Ledger:l},nil
}
