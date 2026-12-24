//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "time"

 "filippo.io/age"
 "golang.org/x/sys/unix"
)

const successorOutboxName = "successor-genesis-outbox.v1"
const successorOutboxPurpose = "rovunet/standby-successor-genesis-outbox/v1"

type successorOutboxBody struct {
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Genesis successorGenesisACK `json:"genesis"`
 LedgerSHA string `json:"ledger_sha256"`
 WireSHA string `json:"wire_sha256"`
}
type successorOutboxRecord struct {
 Wire []byte `json:"wire"`
 Manifest []byte `json:"manifest"`
}
func expectedSuccessorOutbox(c successorCertificate,pins standbyPins,cert []byte,digest string,wire []byte)successorOutboxBody{
 return successorOutboxBody{Version:1,Purpose:successorOutboxPurpose,Genesis:successorGenesisACKFor(c,pins,cert,digest),LedgerSHA:c.LedgerSHA,WireSHA:standbyDigest(wire)}
}

// PrepareSuccessorGenesisOutbox persists the exact encrypted wire before any
// network I/O. Subsequent calls can only recover this signed request, even
// after freshness expires. No uncertain request may be replaced by a newer
// one: an expired request never received requires explicit recovery design.
func PrepareSuccessorGenesisOutbox(dir string,l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,evidence map[string]NodePreparedEvidence,successor ed25519.PrivateKey,recipient *age.X25519Recipient,ack ed25519.PublicKey,now time.Time)([]byte,string,error){
 c,pins,e:=successorGenesisPins(proof,old,cert,recipient,ack);if e!=nil{return nil,"",e}
 if len(successor)!=ed25519.PrivateKeySize||!bytes.Equal(successor.Public().(ed25519.PublicKey),c.Successor)||l==nil||l.Validate()!=nil||l.Controller!=c.Controller{return nil,"",errors.New("invalid successor outbox ledger or signer")}
 state,e:=json.Marshal(l)
 if e!=nil||len(state)>MaxState||standbyDigest(state)!=c.LedgerSHA{return nil,"",errors.New("successor outbox ledger differs from terminal certificate")}
 f,e:=lockStandbyStore(dir);if e!=nil{return nil,"",e};defer f.Close()
 raw,e:=readStandbyFile(f,successorOutboxName)
 if e==nil{
  var rec successorOutboxRecord
  var b successorOutboxBody
  if !standbyCanonical(raw,&rec)||len(rec.Wire)==0||len(rec.Wire)>maxStandbyWire||
    !verifySuccessorCanonicalSigned(rec.Manifest,c.Successor,8192,&b)||!standbyPosition(2,b.Genesis.Digest)||
    b!=expectedSuccessorOutbox(c,pins,cert,b.Genesis.Digest,rec.Wire){return nil,"",errors.New("corrupt or conflicting successor outbox")}
  if e=f.Sync();e!=nil{return nil,"",e}
  return rec.Wire,b.Genesis.Digest,nil
 }
 if !errors.Is(e,unix.ENOENT){return nil,"",e}
 names,e:=f.Readdirnames(-1);if e!=nil{return nil,"",e}
 for _,name:=range names{if !standbyOrphan(name){return nil,"",errors.New("successor outbox directory contains foreign state")}}
 wire,digest,e:=SealSuccessorGenesis(l,proof,old,cert,evidence,successor,recipient,ack,now);if e!=nil{return nil,"",e}
 manifest,e:=Sign(expectedSuccessorOutbox(c,pins,cert,digest,wire),successor);if e!=nil{return nil,"",e}
 raw,e=json.Marshal(successorOutboxRecord{Wire:wire,Manifest:manifest});if e!=nil{return nil,"",e}
 if e=publishStandbyRaw(f,successorOutboxName,raw,false);e!=nil{return nil,"",e}
 return wire,digest,nil
}

// ReplicateSuccessorGenesis links durable outbox, pinned SSH, verified
// independent ACK and candidate bootstrap receipt. Both directories must be
// dedicated private staging locations, neither an operational ledger nor the
// receiving store. A valid completion is repeatable without sending again.
// This function deliberately does not install a manager or grant authority.
func ReplicateSuccessorGenesis(ctx context.Context,peer StandbySSHPeer,outboxDir,bootstrapDir string,l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,evidence map[string]NodePreparedEvidence,successor ed25519.PrivateKey,recipient *age.X25519Recipient,ack ed25519.PublicKey,now time.Time)(string,error){
 wire,digest,e:=PrepareSuccessorGenesisOutbox(outboxDir,l,proof,old,cert,evidence,successor,recipient,ack,now)
 if e!=nil{return "",e}
 if e=VerifySuccessorBootstrapACK(bootstrapDir,l,proof,old,cert,recipient,ack,digest);e==nil{return digest,nil}
 if !errors.Is(e,unix.ENOENT){return "",e}
 // Validate the empty target before contacting the remote. Reacquire and
 // repeat the no-replace check in RecordSuccessorBootstrapACK after ACK.
 f,e:=lockStandbyStore(bootstrapDir);if e!=nil{return "",e}
 names,e:=f.Readdirnames(-1);f.Close()
 if e!=nil{return "",e}
 for _,name:=range names{if !standbyOrphan(name){return "",errors.New("successor bootstrap directory contains foreign state")}}
 receipt,e:=SendSuccessorGenesis(ctx,peer,proof,old,cert,recipient,ack,digest,wire);if e!=nil{return "",e}
 if e=RecordSuccessorBootstrapACK(bootstrapDir,l,proof,old,cert,successor,recipient,ack,digest,receipt);e!=nil{return "",e}
 return digest,nil
}
