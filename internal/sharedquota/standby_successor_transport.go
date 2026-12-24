//go:build linux

package sharedquota

import (
 "bufio"
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/binary"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "time"

 "filippo.io/age"
 "golang.org/x/crypto/ssh"
)

const SuccessorGenesisReceiveCommand = "/usr/local/bin/rovunet standby-genesis-receive"
const SuccessorGenesisReceiverDirectory = "/var/lib/rovunet/standby-genesis-receiver"
const successorGenesisFrameMagic = "RVGENE01"
const successorEpochFrameMagic = "RVEPOC01"
const successorGenesisForcedCommand = "/usr/bin/timeout --signal=KILL 300s " + SuccessorGenesisReceiveCommand

// The new recipient has its own SSH capability. The old checkpoint/key
// capability must not be re-used or widened to accept epoch-one traffic.
func SuccessorGenesisAuthorizedKeyLine(key ssh.PublicKey)(string,error){
 if key==nil||key.Type()!=ssh.KeyAlgoED25519{return "",errors.New("successor genesis requires dedicated Ed25519 SSH key")}
 canonical,e:=ssh.ParsePublicKey(key.Marshal())
 if e!=nil||canonical.Type()!=ssh.KeyAlgoED25519{return "",errors.New("invalid successor genesis SSH key")}
 return `restrict,command="`+successorGenesisForcedCommand+`" `+string(ssh.MarshalAuthorizedKey(canonical)),nil
}

func successorGenesisHeader(size int)([]byte,error){
 if size<=0||size>maxStandbyWire{return nil,errors.New("invalid successor genesis frame length")}
 h:=make([]byte,12)
 copy(h,successorGenesisFrameMagic)
 binary.BigEndian.PutUint32(h[8:12],uint32(size))
 return h,nil
}
func readSuccessorGenesisFrame(r io.Reader)([]byte,error){
 h:=make([]byte,12)
 if _,e:=io.ReadFull(r,h);e!=nil||string(h[:8])!=successorGenesisFrameMagic{return nil,errors.New("invalid successor genesis frame")}
 n:=binary.BigEndian.Uint32(h[8:12])
 if n==0||uint64(n)>uint64(maxStandbyWire){return nil,errors.New("successor genesis frame exceeds limit")}
 wire:=make([]byte,int(n))
 if _,e:=io.ReadFull(r,wire);e!=nil{return nil,errors.New("truncated successor genesis frame")}
 var tail [1]byte
 if n,e:=io.ReadFull(r,tail[:]);n!=0||e!=io.EOF{return nil,errors.New("trailing or incomplete successor genesis frame")}
 return wire,nil
}

// The receiver takes trust only from independently provisioned local files.
// In particular, the sender cannot provide or replace old-controller.pub,
// handover.json, successor.cert, age.key, ack.key, or the private store.
// Neither this function nor the SSH command provisions any missing file.
func ReceiveSuccessorGenesisFromDirectory(dir string,r io.Reader,w io.Writer)error{
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir{return errors.New("invalid successor receiver directory")}
 resolved,e:=filepath.EvalSymlinks(dir)
 if e!=nil||resolved!=dir{return errors.New("successor receiver directory unavailable or symlinked")}
 f,e:=lockStandbyStore(dir);if e!=nil{return errors.New("successor receiver identity unavailable")};defer f.Close()
 var old []byte
 var proof HandoverProof
 var cert []byte
 var identity *age.X25519Identity
 var key ed25519.PrivateKey
 dedicated:=os.Geteuid()!=0&&dir==SuccessorGenesisReceiverDirectory
 if dedicated {
  d,id,ack,x:=readGenesisIdentity(f);if x!=nil{return errors.New("dedicated genesis identity unavailable")}
  b,x:=readGenesisBinding(f,d,id,ack);if x!=nil{return errors.New("dedicated genesis trust unavailable")}
  if x=verifyGenesisHighwater(f,dir,d,b,id,ack,false);x!=nil{return x}
  old,proof,cert,identity,key=d.Old.Controller,b.Proof,b.Certificate,id,ack
 }else{
 old,e=readStandbyFileLimit(f,"old-controller.pub",ed25519.PublicKeySize)
 if e!=nil||len(old)!=ed25519.PublicKeySize{return errors.New("old controller pin unavailable")}
 raw,e:=readStandbyFileLimit(f,"handover.json",maxNodeFenceWire)
 if e!=nil||!standbyCanonical(raw,&proof){return errors.New("locally pinned handover proof unavailable")}
 cert,e=readStandbyFileLimit(f,"successor.cert",maxSuccessorCertificate)
 if e!=nil{return errors.New("locally pinned successor certificate unavailable")}
 raw,e=readStandbyFileLimit(f,"age.key",256)
 if e!=nil{return errors.New("successor receiver identity unavailable")}
 identity,e=age.ParseX25519Identity(strings.TrimSpace(string(raw)))
 if e!=nil{return errors.New("invalid successor receiver identity")}
 seed,e:=readStandbyFileLimit(f,"ack.key",ed25519.SeedSize)
 if e!=nil||len(seed)!=ed25519.SeedSize{return errors.New("successor receiver ACK key unavailable")}
 key=ed25519.NewKeyFromSeed(seed)
 if _,_,e=successorGenesisPins(proof,ed25519.PublicKey(old),cert,identity.Recipient(),key.Public().(ed25519.PublicKey));e!=nil{return errors.New("successor receiver trust mismatch")}
 }
 in:=bufio.NewReader(r)
 magic,e:=in.Peek(8);if e!=nil{return errors.New("invalid successor frame")}
 frameMagic:=string(magic)
 var receipt []byte
 switch frameMagic{
 case successorGenesisFrameMagic:
  wire,x:=readSuccessorGenesisFrame(in);if x!=nil{return x}
  receipt,e=AcceptSuccessorGenesis(filepath.Join(dir,"store"),wire,proof,ed25519.PublicKey(old),cert,identity,key,time.Now())
 case successorEpochFrameMagic:
  if dedicated {if _,x:=readStandbyFileLimit(f,genesisAcceptedName,4096);x!=nil{return errors.New("genesis acknowledgement not durable")}}
  if _,x:=in.Discard(8);x!=nil{return x}
  // The bounded position/length parser is identical; only the capability
  // magic differs. The checkpoint signature binds the actual epoch.
  seq,prev,wire,x:=readStandbyFrame(io.MultiReader(strings.NewReader(standbyFrameMagic),in));if x!=nil{return x}
  receipt,e=AcceptSuccessorEpochCheckpoint(filepath.Join(dir,"store"),wire,proof,ed25519.PublicKey(old),cert,identity,key,seq,prev)
 default:return errors.New("invalid successor frame capability")
 }
 if e!=nil{return errors.New("successor checkpoint not acknowledged")}
 if dedicated&&frameMagic==successorGenesisFrameMagic{
  if e=receiverExactFile(f,genesisAcceptedName,receipt);e!=nil{return errors.New("genesis acceptance marker not durable")}
 }
 n,e:=w.Write(receipt)
 if e!=nil||n!=len(receipt){return errors.New("successor checkpoint response lost; retry exact outbox")}
 return nil
}

// Send uses the fixed separately scoped command, pinned host, dedicated SSH
// key and bounded response. Only the exact independent signed ACK succeeds.
func SendSuccessorGenesis(ctx context.Context,peer StandbySSHPeer,proof HandoverProof,old ed25519.PublicKey,cert []byte,recipient *age.X25519Recipient,ack ed25519.PublicKey,digest string,wire []byte)([]byte,error){
 if _,_,e:=successorGenesisPins(proof,old,cert,recipient,ack);e!=nil{return nil,e}
 if !standbyPosition(2,digest){return nil,errors.New("invalid expected successor genesis digest")}
 h,e:=successorGenesisHeader(len(wire));if e!=nil{return nil,e}
 ctx,cancel:=context.WithTimeout(ctx,standbySSHTimeout);defer cancel()
 client,e:=peer.connect(ctx);if e!=nil{return nil,e};defer client.Close()
 session,e:=client.NewSession();if e!=nil{return nil,e};defer session.Close()
 session.Stdin=io.MultiReader(bytes.NewReader(h),bytes.NewReader(wire))
 var out standbyACKBuffer;session.Stdout=&out;session.Stderr=io.Discard
 if e=session.Run(SuccessorGenesisReceiveCommand);e!=nil||ctx.Err()!=nil{return nil,errors.New("successor genesis delivery ambiguous; retain exact outbox")}
 if e=VerifySuccessorGenesisACK(out.buf.Bytes(),proof,old,cert,recipient,ack,digest);e!=nil{return nil,errors.New("successor genesis ACK binding mismatch")}
 return append([]byte(nil),out.buf.Bytes()...),nil
}

// Keep canonical provisioning encoding private to the receiver owner. This
// helper serializes only the public proof, not ledger bytes or private keys.
func SuccessorGenesisHandoverJSON(proof HandoverProof,old ed25519.PublicKey)([]byte,error){
 if _,e:=verifyHandoverProof(proof,old);e!=nil{return nil,e}
 return json.Marshal(proof)
}

// SendCheckpoint transmits one mutation in the independently pinned epoch
// capability. It verifies both the exact checkpoint digest and ledger hash.
// Ambiguity must retain the caller's staged wire; it is never a commit.
func (e *SuccessorEpoch) SendCheckpoint(ctx context.Context,peer StandbySSHPeer,sequence uint64,previous,digest,ledgerSHA string,wire []byte)([]byte,error){
 if !e.position(sequence,previous)||!standbyPosition(2,digest)||!standbyPosition(2,ledgerSHA){return nil,errors.New("invalid expected successor epoch checkpoint")}
 h,x:=standbyHeader(sequence,previous,len(wire));if x!=nil{return nil,x}
 copy(h,successorEpochFrameMagic)
 ctx,cancel:=context.WithTimeout(ctx,standbySSHTimeout);defer cancel()
 client,x:=peer.connect(ctx);if x!=nil{return nil,x};defer client.Close()
 session,x:=client.NewSession();if x!=nil{return nil,x};defer session.Close()
 session.Stdin=io.MultiReader(bytes.NewReader(h),bytes.NewReader(wire))
 var out standbyACKBuffer;session.Stdout=&out;session.Stderr=io.Discard
 if x=session.Run(SuccessorGenesisReceiveCommand);x!=nil||ctx.Err()!=nil{return nil,errors.New("successor epoch delivery ambiguous; retain exact checkpoint")}
 if x=e.VerifyACK(out.buf.Bytes(),sequence,previous,digest,ledgerSHA);x!=nil{return nil,x}
 return append([]byte(nil),out.buf.Bytes()...),nil
}

const SuccessorNodeCommand = "/usr/local/bin/rovunet nodes standby-successor-agent"
const successorNodeForcedCommand = "/usr/bin/timeout --signal=KILL 300s " + SuccessorNodeCommand

func SuccessorNodeAuthorizedKeyLine(key ssh.PublicKey)(string,error){
 if key==nil||key.Type()!=ssh.KeyAlgoED25519{return "",errors.New("successor node requires dedicated Ed25519 SSH key")}
 canonical,e:=ssh.ParsePublicKey(key.Marshal())
 if e!=nil||canonical.Type()!=ssh.KeyAlgoED25519{return "",errors.New("invalid successor node SSH key")}
 return `restrict,command="`+successorNodeForcedCommand+`" `+string(ssh.MarshalAuthorizedKey(canonical)),nil
}

// Keep the old manager SSH capability distinct from the successor.
func IsSuccessorNodeFrame(raw []byte)bool{
 return IsNodeFenceRequest(raw)||IsNodePrepareRequest(raw)||IsNodeActivationRequest(raw)||IsNodeEpochReadyRequest(raw)||IsNodeEpochGrantRequest(raw)
}

// Only the new epoch capability is sent; never reuse an old controller
// private key or fall back to password/ambient SSH configuration.
func SendSuccessorNode(ctx context.Context,peer StandbySSHPeer,raw []byte)([]byte,error){
 if len(raw)==0||len(raw)>maxNodeEpochGrant||(!IsNodeActivationRequest(raw)&&!IsNodeEpochReadyRequest(raw)&&!IsNodeEpochGrantRequest(raw)){return nil,errors.New("invalid successor node frame")}
 return sendSuccessorNodeFrame(ctx,peer,raw)
}

// Separate capability for the planned handover ceremony. No generic
// command, ordinary grant, password or ambient SSH configuration.
func SendSuccessorPreparation(ctx context.Context,peer StandbySSHPeer,raw []byte)([]byte,error){
 if !((IsNodeFenceRequest(raw)&&len(raw)<=maxNodeFenceWire)||(IsNodePrepareRequest(raw)&&len(raw)<=maxNodePrepareWire)){return nil,errors.New("invalid successor preparation frame")}
 return sendSuccessorNodeFrame(ctx,peer,raw)
}
func sendSuccessorNodeFrame(ctx context.Context,peer StandbySSHPeer,raw []byte)([]byte,error){
 ctx,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
 client,err:=peer.connect(ctx);if err!=nil{return nil,err};defer client.Close()
 session,err:=client.NewSession();if err!=nil{return nil,err};defer session.Close()
 session.Stdin=bytes.NewReader(raw)
 var out successorNodeBuffer
 session.Stdout=&out;session.Stderr=io.Discard
 if err=session.Run(SuccessorNodeCommand);err!=nil||ctx.Err()!=nil{return nil,errors.New("successor node operation ambiguous; allocation remains reserved")}
 return append([]byte(nil),out.Bytes()...),nil
}
type successorNodeBuffer struct{bytes.Buffer}
func (b *successorNodeBuffer) Write(p []byte)(int,error){
 if len(p)>MaxWire-b.Len(){return 0,errors.New("oversized successor node response")}
 return b.Buffer.Write(p)
}
