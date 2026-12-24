//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "os"
 "time"

 "golang.org/x/sys/unix"
)

const successorAuthorityName = "epoch-authority.v1"
const successorAuthorityPurpose = "rovunet/standby-successor-node-authority/v1"
type successorAuthorityRecord struct {
 Purpose string `json:"purpose"`
 Binding successorEpochBinding `json:"binding"`
 Activated int64 `json:"activated"`
 Evidence map[string]NodeActivatedEvidence `json:"evidence"`
}
func (j SuccessorEpochJournal) readAuthority(f *os.File)(successorAuthorityRecord,error){
 var r successorAuthorityRecord
 raw,err:=readStandbyFileLimit(f,successorAuthorityName,MaxWire);if err!=nil{return r,err}
 if !verifySuccessorCanonicalSigned(raw,j.Epoch.certificate.Successor,MaxWire,&r)||r.Purpose!=successorAuthorityPurpose||r.Binding!=j.Epoch.binding||
  r.Activated<=0||j.Epoch.verifyActivationRoster(r.Evidence,time.Unix(r.Activated,0))!=nil{return r,errors.New("invalid durable successor authority proof")}
 return r,nil
}
func (j SuccessorEpochJournal) requireActivated(f *os.File)error{
 _,err:=j.readAuthority(f)
 if err!=nil{return errors.New("complete durable node activation proof unavailable")}
 return nil
}

// ActivateNodeAuthority proves the entire certified roster at the exact
// genesis head before any operational request. Retain all signed evidence
// privately and durably. A retry may recover the same proof at its signed
// recording time, but may not overwrite it or adopt an advanced journal.
func (j SuccessorEpochJournal) ActivateNodeAuthority(dir string,evidence map[string]NodeActivatedEvidence,now time.Time)error{
 if !j.valid(){return errors.New("invalid successor journal identity")}
 f,err:=lockStandbyStore(dir);if err!=nil{return err};defer f.Close()
 h,l,_,err:=j.readHead(f);if err!=nil{return err}
 if p,_,err:=j.readPending(f);err!=nil||p!=nil{return errors.New("successor journal recovery required")}
 saved,err:=j.readAuthority(f)
 if err==nil{
  a,x:=json.Marshal(saved.Evidence);b,y:=json.Marshal(evidence)
  if x!=nil||y!=nil||!bytes.Equal(a,b){return errors.New("different successor node activation proof")}
  return f.Sync()
 }
 if !errors.Is(err,unix.ENOENT){return err}
 if h.Sequence!=j.Epoch.binding.GenesisSequence||now.Unix()<=0||j.Epoch.VerifyAllNodeActivations(l,evidence,now)!=nil{return errors.New("exact genesis and fresh activation receipts required")}
 r:=successorAuthorityRecord{Purpose:successorAuthorityPurpose,Binding:j.Epoch.binding,Activated:now.Unix(),Evidence:evidence}
 raw,err:=Sign(r,j.Signer);if err!=nil{return err}
 return publishStandbyRaw(f,successorAuthorityName,raw,false)
}

// The ceremony may retry only a missing activation record, never a corrupt
// record. It must already be at a verified committed genesis.
func (j SuccessorEpochJournal) ActivationRecorded(dir string)(bool,error){
 if !j.valid(){return false,errors.New("invalid successor journal identity")}
 f,err:=lockStandbyStore(dir);if err!=nil{return false,err};defer f.Close()
 h,_,_,err:=j.readHead(f);if err!=nil{return false,err}
 if p,_,e:=j.readPending(f);e!=nil||p!=nil{return false,errors.New("successor journal recovery required")}
 if h.Sequence!=j.Epoch.binding.GenesisSequence{return false,errors.New("candidate activation requires genesis")}
 _,err=j.readAuthority(f)
 if errors.Is(err,unix.ENOENT){return false,nil}
 if err!=nil{return false,err}
 return true,f.Sync()
}

const successorOperationalName = "epoch-operational.v1"
const successorOperationalPurpose = "rovunet/standby-successor-operational/v1"

type successorOperationalRecord struct {
 Purpose string `json:"purpose"`
 Binding successorEpochBinding `json:"binding"`
 Sequence uint64 `json:"sequence"`
 Started int64 `json:"started"`
 LedgerSHA string `json:"ledger_sha256"`
}

func (j SuccessorEpochJournal) readOperational(f *os.File)(successorOperationalRecord,error){
 var r successorOperationalRecord
 raw,err:=readStandbyFileLimit(f,successorOperationalName,8192);if err!=nil{return r,err}
 if !verifySuccessorCanonicalSigned(raw,j.Epoch.certificate.Successor,8192,&r)||r.Purpose!=successorOperationalPurpose||r.Binding!=j.Epoch.binding||
  r.Sequence!=j.Epoch.binding.GenesisSequence+1||r.Started<=0||!standbyPosition(2,r.LedgerSHA){return r,errors.New("invalid successor operational intent")}
 return r,nil
}

// A private listener can start for recovery, but cannot publish until
// StartOperational has independently committed the health reset.
func (j SuccessorEpochJournal) CheckOperationalAuthority(dir string)error{
 if !j.valid(){return errors.New("invalid successor journal identity")}
 f,err:=lockStandbyStore(dir);if err!=nil{return err};defer f.Close()
 if err=j.requireActivated(f);err!=nil{return err}
 if _,_,_,err=j.readHead(f);err!=nil{return err}
 _,_,err=j.readPending(f)
 return err
}
func successorInitialHealth(l *Ledger,at time.Time)(*Ledger,string,error){
 raw,err:=json.Marshal(l);if err!=nil{return nil,"",err}
 var next Ledger
 if err=json.Unmarshal(raw,&next);err!=nil{return nil,"",err}
 for _,n:=range next.Nodes{if err=next.RecordHealth(n.ID,false,at);err!=nil{return nil,"",err}}
 raw,err=json.Marshal(&next);if err!=nil{return nil,"",err}
 return &next,standbyDigest(raw),nil
}

// Called under the coordinator write.lock. Only the exact genesis can
// begin operation. Persist the initial health reset intent before delivery,
// then recover the same candidate after a lost ACK. Prior-epoch routing
// receipts cannot become visible just by installing the successor profile.
func (j SuccessorEpochJournal) StartOperational(ctx context.Context,dir string,now time.Time)error{
 if err:=j.CheckOperationalAuthority(dir);err!=nil{return err}
 f,err:=lockStandbyStore(dir);if err!=nil{return err}
 h,l,_,err:=j.readHead(f);if err!=nil{f.Close();return err}
 r,err:=j.readOperational(f)
 if errors.Is(err,unix.ENOENT){
  if p,_,e:=j.readPending(f);e!=nil||p!=nil||h.Sequence!=j.Epoch.binding.GenesisSequence||now.Unix()<=0{f.Close();return errors.New("operational start requires untouched genesis")}
  _,digest,e:=successorInitialHealth(l,now);if e!=nil{f.Close();return e}
  r=successorOperationalRecord{Purpose:successorOperationalPurpose,Binding:j.Epoch.binding,Sequence:h.Sequence+1,Started:now.Unix(),LedgerSHA:digest}
  raw,e:=Sign(r,j.Signer);if e!=nil{f.Close();return e}
  err=publishStandbyRaw(f,successorOperationalName,raw,false)
 }
 f.Close()
 if err!=nil{return err}
 if err=j.Recover(ctx,dir);err!=nil{return err}
 cp,err:=j.ReadCommitted(dir);if err!=nil{return err}
 if cp.Sequence==j.Epoch.binding.GenesisSequence{
  next,digest,e:=successorInitialHealth(cp.Ledger,time.Unix(r.Started,0));if e!=nil||digest!=r.LedgerSHA{return errors.New("successor startup candidate mismatch")}
  if err=j.Commit(ctx,dir,cp.Ledger,next);err!=nil{return err}
 }
 _,err=j.ReadOperational(dir)
 return err
}

func (j SuccessorEpochJournal) ReadOperational(dir string)(*StandbyCheckpoint,error){
 cp,_,err:=j.OperationalPosition(dir);return cp,err
}

// OperationalPosition returns the verified local commit time under the same lock.
// This timestamp is advisory; it proves neither remote liveness nor fencing.
func (j SuccessorEpochJournal) OperationalPosition(dir string)(*StandbyCheckpoint,time.Time,error){
 if !j.valid(){return nil,time.Time{},errors.New("invalid successor journal identity")}
 f,err:=lockStandbyStore(dir);if err!=nil{return nil,time.Time{},err};defer f.Close()
 if err=j.requireActivated(f);err!=nil{return nil,time.Time{},err}
 r,err:=j.readOperational(f);if err!=nil{return nil,time.Time{},err}
 h,l,_,err:=j.readHead(f);if err!=nil{return nil,time.Time{},err}
 if p,_,e:=j.readPending(f);e!=nil||p!=nil{return nil,time.Time{},errors.New("successor journal recovery required")}
 if h.Sequence<r.Sequence||h.Sequence==r.Sequence&&h.LedgerSHA!=r.LedgerSHA{return nil,time.Time{},errors.New("successor startup not committed")}
 if err=f.Sync();err!=nil{return nil,time.Time{},err}
 var st unix.Stat_t
 if err=unix.Fstatat(int(f.Fd()),successorJournalHeadName,&st,unix.AT_SYMLINK_NOFOLLOW);err!=nil{return nil,time.Time{},err}
 return &StandbyCheckpoint{Sequence:h.Sequence,Digest:h.Digest,Ledger:l},time.Unix(st.Mtim.Sec,st.Mtim.Nsec).UTC(),nil
}
