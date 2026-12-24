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

const receiverProvisionPurpose="rovunet/standby-receiver-provision/v1"
const receiverDraftName="receiver-setup.pending"
const receiverReadyName="receiver-setup.ready"

type StandbyReceiverPins struct {
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Controller []byte `json:"controller"`
 Recipient string `json:"recipient"`
 ACKPublicKey []byte `json:"ack_public_key"`
 TransportKey []byte `json:"transport_key"`
}
type standbyReceiverDraft struct {
 Pins StandbyReceiverPins `json:"pins"`
 AgeIdentity string `json:"age_identity"`
 ACKSeed []byte `json:"ack_seed"`
}

func validateReceiverPins(p StandbyReceiverPins,controller ed25519.PublicKey,identity *age.X25519Identity,ack ed25519.PrivateKey) error {
 if p.Version!=1||p.Purpose!=receiverProvisionPurpose||!bytes.Equal(p.Controller,controller)||identity==nil||p.Recipient!=identity.Recipient().String()||len(ack)!=ed25519.PrivateKeySize||!bytes.Equal(p.ACKPublicKey,ack.Public().(ed25519.PublicKey)){
  return errors.New("receiver setup identity mismatch")
 }
 if _,e:=makeStandbyPins(controller,identity.Recipient(),ack.Public().(ed25519.PublicKey));e!=nil{return e}
 transport,e:=ssh.ParsePublicKey(p.TransportKey)
 if e!=nil||transport.Type()!=ssh.KeyAlgoED25519||!bytes.Equal(transport.Marshal(),p.TransportKey){return errors.New("invalid receiver transport pin")}
 for _,key:=range []ed25519.PublicKey{controller,ack.Public().(ed25519.PublicKey)}{
  other,e:=ssh.NewPublicKey(key);if e!=nil||bytes.Equal(other.Marshal(),p.TransportKey){return errors.New("receiver transport must be independent")}
 }
 return nil
}
func receiverProvisionReady(f *os.File,controller ed25519.PublicKey,identity *age.X25519Identity,ack ed25519.PrivateKey)(StandbyReceiverPins,error){
 var p StandbyReceiverPins
 raw,e:=readStandbyFileLimit(f,receiverReadyName,4096);if e!=nil{return p,e}
 if Verify(raw,ack.Public().(ed25519.PublicKey),&p)!=nil||validateReceiverPins(p,controller,identity,ack)!=nil{return p,errors.New("invalid receiver setup seal")}
 exact,e:=Sign(p,ack);if e!=nil||!bytes.Equal(exact,raw){return p,errors.New("noncanonical receiver setup seal")}
 return p,nil
}
func receiverExactFile(f *os.File,name string,raw []byte)error{
 old,e:=readStandbyFileLimit(f,name,4096)
 if e==nil{if !bytes.Equal(old,raw){return errors.New("conflicting receiver setup file")};return f.Sync()}
 if !errors.Is(e,unix.ENOENT){return e}
 return publishStandbyRaw(f,name,raw,false)
}
func readReceiverDraft(f *os.File)(standbyReceiverDraft,*age.X25519Identity,ed25519.PrivateKey,error){
 var d standbyReceiverDraft
 raw,e:=readStandbyFileLimit(f,receiverDraftName,4096);if e!=nil{return d,nil,nil,e}
 if !standbyCanonical(raw,&d)||len(d.ACKSeed)!=ed25519.SeedSize{return d,nil,nil,errors.New("invalid receiver setup draft")}
 id,e:=age.ParseX25519Identity(d.AgeIdentity);if e!=nil||id.String()!=d.AgeIdentity{return d,nil,nil,errors.New("invalid receiver setup recipient")}
 ack:=ed25519.NewKeyFromSeed(d.ACKSeed)
 if e=validateReceiverPins(d.Pins,ed25519.PublicKey(d.Pins.Controller),id,ack);e!=nil{return d,nil,nil,e}
 return d,id,ack,nil
}
func verifyReceiverStore(dir string,controller ed25519.PublicKey,id *age.X25519Identity,ack ed25519.PrivateKey)error{
 pub:=ack.Public().(ed25519.PublicKey)
 pins,e:=makeStandbyPins(controller,id.Recipient(),pub);if e!=nil{return e}
 f,e:=lockStandbyStore(filepath.Join(dir,"store"));if e!=nil{return e};defer f.Close()
 if _,_,e=loadStandbyRecord(f,standbyStateName,pins,controller,id,pub);e!=nil{return e}
 return f.Sync()
}

// ProvisionStandbyReceiver is local-only, under the dedicated receiver UID.
// The setup draft is private and durable before materializing any identity.
// The ready seal precedes all network receives. Once sealed, missing material
// or state is never re-created. Only public pins are returned.
func ProvisionStandbyReceiver(dir string,controller ed25519.PublicKey,transport ssh.PublicKey)(StandbyReceiverPins,error){
 var zero StandbyReceiverPins
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir||len(controller)!=ed25519.PublicKeySize||transport==nil||transport.Type()!=ssh.KeyAlgoED25519{return zero,errors.New("invalid receiver setup inputs")}
 resolved,e:=filepath.EvalSymlinks(dir);if e!=nil||resolved!=dir{return zero,errors.New("unsafe receiver directory")}
 f,e:=lockStandbyStore(dir);if e!=nil{return zero,e};defer f.Close()
 // Ready means keys and store must already exist, even if a draft remains.
 if _,e=readStandbyFileLimit(f,receiverReadyName,4096);e==nil{
  pub,id,ack,x:=readStandbyReceiverIdentity(f);if x!=nil{return zero,x}
  p,x:=receiverProvisionReady(f,pub,id,ack);if x!=nil{return zero,x}
  if !bytes.Equal(p.Controller,controller)||!bytes.Equal(p.TransportKey,transport.Marshal()){return zero,errors.New("receiver already pinned differently")}
  if x=verifyReceiverStore(dir,pub,id,ack);x!=nil{return zero,x}
  d,_,_,x:=readReceiverDraft(f)
  if x==nil{
   signed,y:=Sign(d.Pins,ack);existing,z:=readStandbyFileLimit(f,receiverReadyName,4096)
   if y!=nil||z!=nil||!bytes.Equal(signed,existing)||!bytes.Equal(d.ACKSeed,ack.Seed())||d.AgeIdentity!=id.String(){return zero,errors.New("conflicting retained receiver setup")}
   if x=unix.Unlinkat(int(f.Fd()),receiverDraftName,0);x!=nil{return zero,x}
   if x=f.Sync();x!=nil{return zero,x}
  }else if !errors.Is(x,unix.ENOENT){return zero,x}
  return p,nil
 }else if !errors.Is(e,unix.ENOENT){return zero,e}
 d,id,ack,e:=readReceiverDraft(f)
 if errors.Is(e,unix.ENOENT){
  names,x:=f.Readdirnames(-1);if x!=nil{return zero,x}
  for _,n:=range names{if !standbyOrphan(n){return zero,errors.New("receiver state already exists; refusing new identity")}}
  id,e=age.GenerateX25519Identity();if e!=nil{return zero,e}
  pub,key,x:=ed25519.GenerateKey(rand.Reader);if x!=nil{return zero,x};ack=key
  d=standbyReceiverDraft{Pins:StandbyReceiverPins{Version:1,Purpose:receiverProvisionPurpose,Controller:controller,Recipient:id.Recipient().String(),ACKPublicKey:pub,TransportKey:transport.Marshal()},AgeIdentity:id.String(),ACKSeed:ack.Seed()}
  if e=validateReceiverPins(d.Pins,controller,id,ack);e!=nil{return zero,e}
  raw,x:=json.Marshal(d);if x!=nil{return zero,x}
  if e=publishStandbyRaw(f,receiverDraftName,raw,false);e!=nil{return zero,e}
 }else if e!=nil{return zero,e}
 if !bytes.Equal(d.Pins.Controller,controller)||!bytes.Equal(d.Pins.TransportKey,transport.Marshal()){return zero,errors.New("conflicting receiver setup draft")}
 for n,b:=range map[string][]byte{"controller.pub":controller,"age.key":[]byte(id.String()+"\n"),"ack.key":ack.Seed()}{
  if e=receiverExactFile(f,n,b);e!=nil{return zero,e}
 }
 if e=unix.Mkdirat(int(f.Fd()),"store",0700);e!=nil&&!errors.Is(e,unix.EEXIST){return zero,e}
 if e=f.Sync();e!=nil{return zero,e}
 if e=InitStandbyStore(filepath.Join(dir,"store"),controller,id,ack.Public().(ed25519.PublicKey));e!=nil{return zero,e}
 raw,e:=Sign(d.Pins,ack);if e!=nil{return zero,e}
 if e=publishStandbyRaw(f,receiverReadyName,raw,false);e!=nil{return zero,e}
 if e=unix.Unlinkat(int(f.Fd()),receiverDraftName,0);e!=nil{return zero,e}
 if e=f.Sync();e!=nil{return zero,e}
 return d.Pins,nil
}
