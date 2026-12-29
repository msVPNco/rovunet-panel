//go:build linux

package sharedquota

import (
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "os"

 "filippo.io/age"
)

// Version two replaces the single version-one genesis record in place.
// Genesis ACK and highwater stay in the same record as the latest encrypted
// ledger. There is no separate missing-head fallback to an old genesis.
type successorEpochRecord struct {
 Version int `json:"version"`
 GenesisDigest string `json:"genesis_digest"`
 GenesisACK []byte `json:"genesis_ack"`
 Sequence uint64 `json:"sequence"`
 Previous string `json:"previous"`
 Digest string `json:"digest"`
 LedgerSHA string `json:"ledger_sha256"`
 Wire []byte `json:"wire"`
 ACK []byte `json:"ack"`
}

type successorEpochAccess struct {
 epoch *SuccessorEpoch
 checkpoint *StandbyCheckpoint
 previous string
 ledgerSHA string
 ack []byte
}
func readSuccessorEpochLocked(f *os.File,proof HandoverProof,old ed25519.PublicKey,cert []byte,identity *age.X25519Identity,ack ed25519.PublicKey)(*successorEpochAccess,error){
 if identity==nil{return nil,errors.New("successor epoch identity unavailable")}
 raw,x:=readStandbyFile(f,successorGenesisName);if x!=nil{return nil,x}
 var genesis successorGenesisRecord
 if standbyCanonical(raw,&genesis)&&genesis.Version==1{
  cp,b,x:=openSuccessorGenesis(genesis.Wire,proof,old,cert,identity,ack);if x!=nil{return nil,x}
  epoch,x:=NewSuccessorEpoch(proof,old,cert,identity.Recipient(),ack,cp.Digest,genesis.ACK);if x!=nil{return nil,x}
  return &successorEpochAccess{epoch:epoch,checkpoint:cp,previous:b.Previous,ledgerSHA:b.LedgerSHA,ack:genesis.ACK},nil
 }
 var r successorEpochRecord
 if !standbyCanonical(raw,&r)||r.Version!=2{return nil,errors.New("corrupt successor epoch record")}
 epoch,x:=NewSuccessorEpoch(proof,old,cert,identity.Recipient(),ack,r.GenesisDigest,r.GenesisACK);if x!=nil{return nil,x}
 cp,ledgerSHA,x:=epoch.openCheckpoint(r.Wire,identity,r.Sequence,r.Previous)
 if x!=nil||cp.Digest!=r.Digest||ledgerSHA!=r.LedgerSHA||epoch.verifyLedgerACK(r.ACK,r.Sequence,r.Previous,r.Digest,r.LedgerSHA,cp.Ledger)!=nil{return nil,errors.New("unverified successor epoch highwater")}
 return &successorEpochAccess{epoch:epoch,checkpoint:cp,previous:r.Previous,ledgerSHA:ledgerSHA,ack:r.ACK},nil
}

// In addition to ledger invariants, prevent a replicated change from
// silently dropping a known account, replacing its token, decreasing its
// revision, or reactivating a node retired in an earlier checkpoint.
// This is not a substitute for the live writer's signed receipt and grant
// state machine: only validated mutations may enter its future journal.
func successorEpochTransitionOK(before,after *Ledger)bool{
 for _,n:=range before.Nodes{
  got:=after.Node(n.ID)
  if got==nil||(n.Retired&&!got.Retired)||got.HealthEpoch<n.HealthEpoch{return false}
 }
 for _,a:=range before.Accounts{
  got:=after.Account(a.ID)
  if got==nil||got.Token!=a.Token||got.Revision<a.Revision||len(got.History)<len(a.History){return false}
  for i,h:=range a.History{if got.History[i]!=h{return false}}
  if got.Period==a.Period{
   if len(got.History)!=len(a.History)||got.QuotaGB!=a.QuotaGB||got.Expires!=a.Expires||(a.Revoked&&!got.Revoked){return false}
   for _,prior:=range a.Grants{
    g:=got.Allocation(prior.Grant.ID)
    if g==nil||g.Grant!=prior.Grant||(prior.State=="closed"&&(g.State!="closed"||g.Charged!=prior.Charged))||
     (prior.State=="closing"&&g.State!="closing"&&g.State!="closed")||(prior.State=="active"&&g.State=="pending")||
     (prior.Last!=nil&&(g.Last==nil||g.Last.Confirmed<prior.Last.Confirmed)){return false}
   }
  }else{
   // A period can roll only after every old reservation has closed and
   // the exact old totals have been appended to immutable history.
   for _,g:=range a.Grants{if g.State!="closed"{return false}}
   if len(got.History)!=len(a.History)+1||got.History[len(a.History)]!=(PeriodSummary{Period:a.Period,QuotaGB:a.QuotaGB,Confirmed:a.Confirmed(),ChargedGB:a.ReservedGB()}){return false}
   for _,h:=range got.History{if got.Period==h.Period{return false}}
  }
 }
 return true
}

// AcceptSuccessorEpochCheckpoint advances the single certified successor
// replica atomically. No initialization, reset, grant, or promotion is
// available here. Exact retransmission after crash returns the prior ACK;
// replay of genesis or an older checkpoint cannot overwrite the highwater.
func AcceptSuccessorEpochCheckpoint(dir string,wire []byte,proof HandoverProof,old ed25519.PublicKey,cert []byte,identity *age.X25519Identity,ackKey ed25519.PrivateKey,sequence uint64,previous string)([]byte,error){
 if identity==nil||len(ackKey)!=ed25519.PrivateKeySize{return nil,errors.New("successor epoch identity unavailable")}
 f,x:=lockStandbyStore(dir);if x!=nil{return nil,x};defer f.Close()
 current,x:=readSuccessorEpochLocked(f,proof,old,cert,identity,ackKey.Public().(ed25519.PublicKey));if x!=nil{return nil,x}
 epoch:=current.epoch
 cp,ledgerSHA,x:=epoch.openCheckpoint(wire,identity,sequence,previous);if x!=nil{return nil,x}
 if sequence==current.checkpoint.Sequence&&previous==current.previous&&cp.Digest==current.checkpoint.Digest&&ledgerSHA==current.ledgerSHA{
  if x=f.Sync();x!=nil{return nil,x}
  return current.ack,nil
 }
 if current.checkpoint.Sequence==^uint64(0)||sequence!=current.checkpoint.Sequence+1||previous!=current.checkpoint.Digest||
  !successorEpochTransitionOK(current.checkpoint.Ledger,cp.Ledger){return nil,errors.New("successor epoch highwater or ledger transition conflict")}
 ack,x:=Sign(epoch.ackBody(sequence,previous,cp.Digest,ledgerSHA,permitRoot(cp.Ledger)),ackKey);if x!=nil{return nil,x}
 raw,x:=json.Marshal(successorEpochRecord{Version:2,GenesisDigest:epoch.binding.GenesisDigest,GenesisACK:epoch.genesisACK,Sequence:sequence,Previous:previous,Digest:cp.Digest,LedgerSHA:ledgerSHA,Wire:wire,ACK:ack})
 if x!=nil{return nil,x}
 // Existing record and both signatures checked under the exclusive lock.
 // Rename and fsync publish highwater, encrypted ledger and ACK together.
 if x=publishStandbyRaw(f,successorGenesisName,raw,true);x!=nil{return nil,x}
 return ack,nil
}

// ReadSuccessorEpochHead provides a verified read-only snapshot of the
// current successor replica, including genesis if no advances exist.
func ReadSuccessorEpochHead(dir string,proof HandoverProof,old ed25519.PublicKey,cert []byte,identity *age.X25519Identity,ack ed25519.PublicKey)(*StandbyCheckpoint,[]byte,error){
 f,x:=lockStandbyStore(dir);if x!=nil{return nil,nil,x};defer f.Close()
 current,x:=readSuccessorEpochLocked(f,proof,old,cert,identity,ack);if x!=nil{return nil,nil,x}
 if x=f.Sync();x!=nil{return nil,nil,x}
 return current.checkpoint,current.ack,nil
}
