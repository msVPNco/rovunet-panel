//go:build linux

package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "time"

 "filippo.io/age"
 "golang.org/x/sys/unix"
)

// These frames are exclusively for a local anonymous pipe between the root
// candidate and its dedicated receiver UID. No SSH receiver accepts them.
// No recipient identity, ACK seed or controller private key leaves the UID.
const MaxLocalReceiverCeremony = MaxState + 1024*1024
type LocalReceiverCeremonyRequest struct {
 Phase string `json:"phase"`
 Pins StandbyReceiverPins `json:"pins"`
 Successor []byte `json:"successor"`
 Intent []byte `json:"intent,omitempty"`
 Evidence map[string]NodeFenceEvidence `json:"evidence,omitempty"`
}
type LocalReceiverCeremonyResponse struct {
 Checkpoint *StandbyCheckpoint `json:"checkpoint"`
 Proof HandoverProof `json:"proof"`
 Certificate []byte `json:"certificate,omitempty"`
}
func VerifyLocalReceiverCeremony(q LocalReceiverCeremonyRequest,r LocalReceiverCeremonyResponse)error{
 old,ack:=ed25519.PublicKey(q.Pins.Controller),ed25519.PublicKey(q.Pins.ACKPublicKey)
 recipient,e:=age.ParseX25519Recipient(q.Pins.Recipient);if e!=nil{return e}
 pins,e:=makeStandbyPins(old,recipient,ack);if e!=nil{return e}
 b,e:=verifyHandoverProof(r.Proof,old);if e!=nil{return e}
 cp:=r.Checkpoint
 if cp==nil||cp.Ledger==nil||cp.Ledger.Validate()!=nil||cp.Ledger.Controller!=BindingID(old)||b.Pins!=pins||!bytes.Equal(b.Successor,q.Successor)||cp.Sequence!=b.Sequence||cp.Digest!=b.Digest||!independentHandoverSuccessor(cp.Ledger,b.Successor){return errors.New("local terminal snapshot differs from independent pins")}
 raw,e:=json.Marshal(cp.Ledger);if e!=nil||len(raw)>MaxState||standbyDigest(raw)!=b.LedgerSHA{return errors.New("local terminal ledger hash mismatch")}
 if q.Phase=="read"&&len(r.Certificate)!=0||q.Phase=="prepare"&&len(r.Certificate)==0{return errors.New("invalid local ceremony response phase")}
 if len(r.Certificate)>0{
  c,e:=verifySuccessorCertificate(r.Certificate,r.Proof,old);if e!=nil{return e}
  actual,e:=json.Marshal(c.Roster);if e!=nil{return e}
  expected,e:=json.Marshal(successorRoster(cp.Ledger));if e!=nil||!bytes.Equal(actual,expected){return errors.New("local certificate roster differs from terminal ledger")}
 }
 return nil
}

// Execute under receiver UID. The existing terminal store remains the sole
// issuer of the successor certificate; no parallel root-owned copy exists.
func LocalReceiverCeremony(dir string,q LocalReceiverCeremonyRequest,now time.Time)(LocalReceiverCeremonyResponse,error){
 var zero LocalReceiverCeremonyResponse
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir||len(q.Successor)!=ed25519.PublicKeySize||now.Unix()<=0{return zero,errors.New("invalid local ceremony scope")}
 if q.Phase!="read"&&q.Phase!="prepared"&&q.Phase!="prepare"||q.Phase!="prepare"&&(len(q.Intent)!=0||len(q.Evidence)!=0)||q.Phase=="prepare"&&len(q.Intent)==0{return zero,errors.New("invalid local ceremony request phase")}
 resolved,e:=filepath.EvalSymlinks(dir);if e!=nil||resolved!=dir{return zero,errors.New("invalid local receiver directory")}
 f,e:=lockStandbyStore(dir);if e!=nil{return zero,e};defer f.Close()
 if _,e=readStandbyFileLimit(f,receiverDraftName,4096);!errors.Is(e,unix.ENOENT){return zero,errors.New("receiver setup incomplete")}
 old,id,ack,e:=readStandbyReceiverIdentity(f);if e!=nil{return zero,e}
 actual,e:=receiverProvisionReady(f,old,id,ack);if e!=nil{return zero,e}
 a,e:=json.Marshal(actual);if e!=nil{return zero,e};b,e:=json.Marshal(q.Pins)
 if e!=nil||!bytes.Equal(a,b){return zero,errors.New("independent local receiver pins mismatch")}
 store:=filepath.Join(dir,"store");pub:=ack.Public().(ed25519.PublicKey)
 cp,proof,e:=ReadSealedStandbyHandover(store,old,id,pub);if e!=nil{return zero,e}
 r:=LocalReceiverCeremonyResponse{Checkpoint:cp,Proof:proof}
 // Validate the terminal identity and ledger before the sole possible write.
 check:=q;check.Phase="read"
 if e=VerifyLocalReceiverCeremony(check,r);e!=nil{return zero,e}
 if q.Phase=="prepare"{
  if _,e=PrepareStandbySuccessor(store,old,id,ack,q.Intent,q.Evidence,now);e!=nil{return zero,e}
 }
 if q.Phase!="read"{
  next,nextProof,cert,x:=ReadPreparedStandbySuccessor(store,old,id,pub)
  if os.IsNotExist(x)&&q.Phase=="prepared"{
   // Missing certificate alone is not a new authority; recheck the same
   // immutable terminal checkpoint before reporting unprepared.
   again,p,x:=ReadSealedStandbyHandover(store,old,id,pub)
   if x!=nil||again.Digest!=cp.Digest||proofDigest(p)!=proofDigest(proof){return zero,errors.New("terminal checkpoint unavailable")}
  }else if x!=nil{return zero,x}else{
   if next.Digest!=cp.Digest||proofDigest(nextProof)!=proofDigest(proof){return zero,errors.New("terminal checkpoint changed")}
   r.Certificate=cert
  }
 }
 if e=VerifyLocalReceiverCeremony(q,r);e!=nil{return zero,e}
 return r,nil
}
