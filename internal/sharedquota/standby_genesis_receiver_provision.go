//go:build linux

package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"

 "filippo.io/age"
 "golang.org/x/crypto/ssh"
 "golang.org/x/sys/unix"
)

const genesisIdentityName = "genesis-identity.v1"
const genesisTrustName = "genesis-trust.v1"
const genesisAcceptedName = "genesis-accepted.v1"
const MaxGenesisReceiverBinding = 2*(maxNodeFenceWire+maxSuccessorCertificate)+8192

type genesisReceiverIdentity struct {
 Old StandbyReceiverPins `json:"old_receiver"`
 New standbyReceiverDraft `json:"new_receiver"`
}
type GenesisReceiverBinding struct {
 Proof HandoverProof `json:"proof"`
 Certificate []byte `json:"certificate"`
}

func genesisReceiverDirectory(dir string)(*os.File,error){
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir{return nil,errors.New("invalid genesis receiver directory")}
 resolved,e:=filepath.EvalSymlinks(dir);if e!=nil||resolved!=dir{return nil,errors.New("unsafe genesis receiver directory")}
 return lockStandbyStore(dir)
}
func validateGenesisIdentity(d genesisReceiverIdentity)(*age.X25519Identity,ed25519.PrivateKey,error){
 old:=d.Old
 recipient,e:=age.ParseX25519Recipient(old.Recipient)
 if e!=nil||recipient.String()!=old.Recipient||old.Version!=1||old.Purpose!=receiverProvisionPurpose{return nil,nil,errors.New("invalid old receiver pins")}
 if _,e=makeStandbyPins(ed25519.PublicKey(old.Controller),recipient,ed25519.PublicKey(old.ACKPublicKey));e!=nil{return nil,nil,e}
 if len(d.New.ACKSeed)!=ed25519.SeedSize{return nil,nil,errors.New("invalid genesis ACK seed")}
 identity,e:=age.ParseX25519Identity(d.New.AgeIdentity)
 if e!=nil||identity.String()!=d.New.AgeIdentity{return nil,nil,errors.New("invalid genesis recipient")}
 ack:=ed25519.NewKeyFromSeed(d.New.ACKSeed)
 p:=d.New.Pins
 if e=validateReceiverPins(p,ed25519.PublicKey(p.Controller),identity,ack);e!=nil{return nil,nil,e}
 if p.Recipient==old.Recipient{return nil,nil,errors.New("genesis recipient must be independent")}
 seen:=map[string]bool{}
 for _,pub:=range [][]byte{old.Controller,old.ACKPublicKey,p.Controller,p.ACKPublicKey}{
  key,x:=ssh.NewPublicKey(ed25519.PublicKey(pub));if x!=nil{return nil,nil,x}
  k:=string(key.Marshal());if seen[k]{return nil,nil,errors.New("genesis signing pins must be independent")};seen[k]=true
 }
 for _,raw:=range [][]byte{old.TransportKey,p.TransportKey}{
  key,x:=ssh.ParsePublicKey(raw);if x!=nil||key.Type()!=ssh.KeyAlgoED25519||!bytes.Equal(key.Marshal(),raw)||seen[string(raw)]{return nil,nil,errors.New("genesis transport pins must be independent")}
  seen[string(raw)]=true
 }
 return identity,ack,nil
}
func readGenesisIdentity(f *os.File)(genesisReceiverIdentity,*age.X25519Identity,ed25519.PrivateKey,error){
 var d genesisReceiverIdentity
 raw,e:=readStandbyFileLimit(f,genesisIdentityName,4096);if e!=nil{return d,nil,nil,e}
 if !standbyCanonical(raw,&d){return d,nil,nil,errors.New("invalid genesis identity capsule")}
 id,ack,e:=validateGenesisIdentity(d);return d,id,ack,e
}
func validateGenesisBinding(d genesisReceiverIdentity,b GenesisReceiverBinding,id *age.X25519Identity,ack ed25519.PrivateKey)error{
 old:=ed25519.PublicKey(d.Old.Controller)
 r,e:=age.ParseX25519Recipient(d.Old.Recipient);if e!=nil{return e}
 expected,e:=makeStandbyPins(old,r,ed25519.PublicKey(d.Old.ACKPublicKey));if e!=nil{return e}
 prior,e:=verifyHandoverProof(b.Proof,old);if e!=nil||prior.Pins!=expected{return errors.New("terminal proof differs from independently pinned old receiver")}
 cert,_,e:=successorGenesisPins(b.Proof,old,b.Certificate,id.Recipient(),ack.Public().(ed25519.PublicKey))
 if e!=nil||!bytes.Equal(cert.Successor,d.New.Pins.Controller){return errors.New("genesis certificate differs from candidate pin")}
 return nil
}
func readGenesisBinding(f *os.File,d genesisReceiverIdentity,id *age.X25519Identity,ack ed25519.PrivateKey)(GenesisReceiverBinding,error){
 var b GenesisReceiverBinding
 raw,e:=readStandbyFileLimit(f,genesisTrustName,MaxGenesisReceiverBinding);if e!=nil{return b,e}
 if !standbyCanonical(raw,&b){return b,errors.New("invalid local genesis trust")}
 return b,validateGenesisBinding(d,b,id,ack)
}
func genesisStoreEmpty(dir string)error{
 f,e:=lockStandbyStore(filepath.Join(dir,"store"));if e!=nil{return e};defer f.Close()
 names,e:=f.Readdirnames(-1);if e!=nil{return e}
 for _,n:=range names{if !standbyOrphan(n){return errors.New("unexpected genesis store state")}}
 return f.Sync()
}

// Public pins are returned; private age and ACK keys never leave this UID.
// One atomic identity capsule precedes store creation. A retained capsule
// can finish an interrupted setup, but a bound or used store is never reset.
func ProvisionGenesisReceiver(dir string,old StandbyReceiverPins,successor ed25519.PublicKey,transport ssh.PublicKey)(StandbyReceiverPins,error){
 var zero StandbyReceiverPins
 if len(successor)!=ed25519.PublicKeySize||transport==nil||transport.Type()!=ssh.KeyAlgoED25519{return zero,errors.New("invalid genesis setup inputs")}
 f,e:=genesisReceiverDirectory(dir);if e!=nil{return zero,e};defer f.Close()
 d,id,ack,e:=readGenesisIdentity(f)
 if errors.Is(e,unix.ENOENT){
  names,x:=f.Readdirnames(-1);if x!=nil{return zero,x}
  for _,n:=range names{if !standbyOrphan(n){return zero,errors.New("genesis state exists without identity")}}
  id,e=age.GenerateX25519Identity();if e!=nil{return zero,e}
  pub,key,x:=ed25519.GenerateKey(rand.Reader);if x!=nil{return zero,x};ack=key
  d=genesisReceiverIdentity{Old:old,New:standbyReceiverDraft{Pins:StandbyReceiverPins{Version:1,Purpose:receiverProvisionPurpose,Controller:successor,Recipient:id.Recipient().String(),ACKPublicKey:pub,TransportKey:transport.Marshal()},AgeIdentity:id.String(),ACKSeed:ack.Seed()}}
  if _,_,e=validateGenesisIdentity(d);e!=nil{return zero,e}
  raw,x:=json.Marshal(d);if x!=nil{return zero,x}
  if e=publishStandbyRaw(f,genesisIdentityName,raw,false);e!=nil{return zero,e}
 }else if e!=nil{return zero,e}
 a,_:=json.Marshal(old);b,_:=json.Marshal(d.Old)
 if !bytes.Equal(a,b)||!bytes.Equal(d.New.Pins.Controller,successor)||!bytes.Equal(d.New.Pins.TransportKey,transport.Marshal()){return zero,errors.New("genesis receiver already pinned differently")}
 if bound,x:=readGenesisBinding(f,d,id,ack);x==nil{
  if x=verifyGenesisHighwater(f,dir,d,bound,id,ack,false);x!=nil{return zero,x}
  return d.New.Pins,nil
 }else if !errors.Is(x,unix.ENOENT){return zero,x}
 if _,x:=readStandbyFileLimit(f,genesisAcceptedName,4096);!errors.Is(x,unix.ENOENT){return zero,errors.New("genesis trust missing beside accepted state")}
 if e=unix.Mkdirat(int(f.Fd()),"store",0700);e!=nil&&!errors.Is(e,unix.EEXIST){return zero,e}
 if e=f.Sync();e!=nil{return zero,e}
 if e=genesisStoreEmpty(dir);e!=nil{return zero,e}
 return d.New.Pins,nil
}

// Binding is exclusively local and does not create an operational writer.
// Trust is one durable canonical record; no network frame supplies it.
func BindGenesisReceiver(dir string,b GenesisReceiverBinding)error{
 f,e:=genesisReceiverDirectory(dir);if e!=nil{return e};defer f.Close()
 d,id,ack,e:=readGenesisIdentity(f);if e!=nil{return e}
 if e=validateGenesisBinding(d,b,id,ack);e!=nil{return e}
 raw,e:=json.Marshal(b);if e!=nil||len(raw)>MaxGenesisReceiverBinding{return errors.New("invalid genesis binding size")}
 existing,e:=readStandbyFileLimit(f,genesisTrustName,MaxGenesisReceiverBinding)
 if e==nil{
  if !bytes.Equal(existing,raw){return errors.New("conflicting genesis certificate")}
  return verifyGenesisHighwater(f,dir,d,b,id,ack,false)
 }
 if !errors.Is(e,unix.ENOENT){return e}
 if _,e=readStandbyFileLimit(f,genesisAcceptedName,4096);!errors.Is(e,unix.ENOENT){return errors.New("genesis trust missing beside accepted state")}
 if e=genesisStoreEmpty(dir);e!=nil{return e}
 return publishStandbyRaw(f,genesisTrustName,raw,false)
}

// Once any genesis ACK can have left the process, a separate durable
// marker must exist. Missing or divergent highwater cannot be initialized.
func verifyGenesisHighwater(f *os.File,dir string,d genesisReceiverIdentity,b GenesisReceiverBinding,id *age.X25519Identity,key ed25519.PrivateKey,requireAccepted bool)error{
 marker,e:=readStandbyFileLimit(f,genesisAcceptedName,4096)
 missing:=errors.Is(e,unix.ENOENT)
 if e!=nil&&!missing{return e}
 if missing&&requireAccepted{return errors.New("genesis not acknowledged")}
 store,e:=lockStandbyStore(filepath.Join(dir,"store"));if e!=nil{return e};defer store.Close()
 head,e:=readSuccessorEpochLocked(store,b.Proof,ed25519.PublicKey(d.Old.Controller),b.Certificate,id,key.Public().(ed25519.PublicKey))
 if missing{
  if errors.Is(e,unix.ENOENT){
   names,x:=store.Readdirnames(-1);if x!=nil{return x}
   for _,n:=range names{if !standbyOrphan(n){return errors.New("unexpected genesis store state")}}
   return store.Sync()
  }
  if e!=nil||!bytes.Equal(head.ack,head.epoch.genesisACK){return errors.New("genesis acceptance marker missing after epoch advance")}
  return store.Sync()
 }
 if e!=nil||!bytes.Equal(marker,head.epoch.genesisACK){return errors.New("accepted genesis highwater missing or mismatched")}
 return store.Sync()
}
