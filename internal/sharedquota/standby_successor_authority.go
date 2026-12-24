//go:build linux

package sharedquota

import (
 "bytes"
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
