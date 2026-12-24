//go:build linux

package cmd

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/base64"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
 "syscall"
 "time"

 "filippo.io/age"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
 "golang.org/x/crypto/ssh"
 "golang.org/x/sys/unix"
)

const candidateCustodyName="successor-custody.json"
const candidateSealName="successor-custody.seal"
const candidateCertName="successor-prepared.cert"
const candidateProofName="successor-handover.json"
const candidateOutboxName="successor-genesis-outbox"
const candidateBootstrapName="successor-bootstrap"

type candidateCustody struct {
 Version int `json:"version"`
 Recipient string `json:"recipient"`
 ACK []byte `json:"ack_public_key"`
 Replica successorPeerPin `json:"replica"`
 Nodes map[string]successorPeerPin `json:"nodes"`
 OldReceiver *sharedquota.StandbyReceiverPins `json:"old_receiver,omitempty"`
}
type candidateSeal struct {
 Purpose string `json:"purpose"`
 Old []byte `json:"old_controller"`
 Proof sharedquota.HandoverProof `json:"proof"`
 Custody candidateCustody `json:"custody"`
}
type candidateCeremony struct {
 dir,store string
 cp *sharedquota.StandbyCheckpoint
 proof sharedquota.HandoverProof
 old,ack,oldACKPublic ed25519.PublicKey
 ctx context.Context
 key,oldACK ed25519.PrivateKey
 oldIdentity *age.X25519Identity
 recipient *age.X25519Recipient
 plan candidateCustody
 runtime *managerSuccessorRuntime
}

// All local ceremony inputs and outputs are private, single-link, bounded.
func candidateRead(path string,limit int)([]byte,error){
 f,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return nil,e};defer f.Close()
 st,e:=f.Stat();if e!=nil{return nil,e}
 owner,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||owner.Uid!=uint32(os.Geteuid())||owner.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()<=0||st.Size()>int64(limit){return nil,errors.New("unsafe candidate ceremony file")}
 b,e:=io.ReadAll(io.LimitReader(f,int64(limit)+1));if e!=nil||len(b)>limit||int64(len(b))!=st.Size(){return nil,errors.New("candidate input unavailable or oversized")}
 if e=f.Sync();e!=nil{return nil,e}
 return b,nil
}
func candidateSyncDir(dir string)error{
 f,e:=os.Open(dir);if e!=nil{return e};defer f.Close();return f.Sync()
}
// Atomic no-replace and exact retry. Never overwrite an existing receipt,
// pin, certificate, or private seed. The enclosing write.lock serializes
// local commands, and renameat2 provides a second no-replacement boundary.
func candidatePut(dir,name string,b []byte)error{
 if len(b)==0||len(b)>sharedquota.MaxWire{return errors.New("invalid candidate artifact size")}
 target:=filepath.Join(dir,name)
 prior,e:=candidateRead(target,sharedquota.MaxWire)
 if e==nil{if !bytes.Equal(prior,b){return errors.New("conflicting candidate artifact")};return candidateSyncDir(dir)}
 if !os.IsNotExist(e){return e}
 f,e:=os.CreateTemp(dir,".candidate-stage-");if e!=nil{return e}
 tmp:=f.Name();defer os.Remove(tmp);defer f.Close()
 if n,x:=f.Write(b);x!=nil||n!=len(b){return errors.New("candidate artifact write failed")}
 if e=f.Sync();e!=nil{return e};if e=f.Close();e!=nil{return e}
 if e=unix.Renameat2(unix.AT_FDCWD,tmp,unix.AT_FDCWD,target,unix.RENAME_NOREPLACE);e!=nil{return e}
 return candidateSyncDir(dir)
}
func candidateOnly(dir string)error{
 primary,e:=managerPrimaryStandbyPresence(dir);if e!=nil{return e};if primary{return errors.New("candidate must not contain primary authority")}
 for _,name:=range []string{"manager.key","ledger.json"}{if _,e=os.Lstat(filepath.Join(dir,name));!os.IsNotExist(e){return errors.New("candidate must not contain old manager state")}}
 return nil
}
func initCandidate(ctx context.Context,dir string)(ed25519.PublicKey,error){
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return nil,e};defer unlock()
 if e=candidateOnly(dir);e!=nil{return nil,e}
 path:=filepath.Join(dir,managerSuccessorKey)
 seed,e:=candidateRead(path,ed25519.SeedSize)
 if e==nil{if len(seed)!=ed25519.SeedSize{return nil,errors.New("candidate key corrupt")};if e=candidateSyncDir(dir);e!=nil{return nil,e};return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey),nil}
 if !os.IsNotExist(e){return nil,e}
 entries,e:=os.ReadDir(dir);if e!=nil{return nil,e}
 for _,entry:=range entries{if entry.Name()!="write.lock"{return nil,errors.New("candidate directory not empty; never regenerate missing key")}}
 pub,key,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{return nil,e}
 if e=candidatePut(dir,managerSuccessorKey,key.Seed());e!=nil{return nil,e}
 return pub,nil
}

func readCandidateCeremony(ctx context.Context,dir,receiver string,requireSeal bool)(*candidateCeremony,error){
 if e:=candidateOnly(dir);e!=nil{return nil,e}
 local:=receiver==""
 if !local{
  if !filepath.IsAbs(receiver)||filepath.Clean(receiver)!=receiver||receiver==dir||strings.HasPrefix(receiver,dir+"/")||strings.HasPrefix(dir,receiver+"/"){return nil,errors.New("candidate and sealed receiver must be separate")}
  st,e:=os.Lstat(receiver);if e!=nil||!st.IsDir(){return nil,errors.New("sealed receiver unavailable")}
  if e=secureDirectory(receiver);e!=nil{return nil,e}
 }
 seed,e:=candidateRead(filepath.Join(dir,managerSuccessorKey),ed25519.SeedSize);if e!=nil||len(seed)!=ed25519.SeedSize{return nil,errors.New("candidate signing key unavailable")}
 key:=ed25519.NewKeyFromSeed(seed)
 raw,e:=candidateRead(filepath.Join(dir,candidateCustodyName),sharedquota.MaxWire);if e!=nil{return nil,e}
 var plan candidateCustody
 if sharedquota.Strict(raw,&plan)!=nil||plan.Version!=1||len(plan.ACK)!=ed25519.PublicKeySize||len(plan.Nodes)>1024{return nil,errors.New("invalid local candidate custody plan")}
 recipient,e:=age.ParseX25519Recipient(plan.Recipient);if e!=nil||recipient.String()!=plan.Recipient{return nil,errors.New("invalid candidate replica recipient")}
 var old,oldACKPublic ed25519.PublicKey
 var oldACK ed25519.PrivateKey
 var identity *age.X25519Identity
 var cp *sharedquota.StandbyCheckpoint
 var proof sharedquota.HandoverProof
 var store,oldRecipient string
 if local{
  if plan.OldReceiver==nil{return nil,errors.New("independent old receiver pins required in local custody plan")}
  q:=sharedquota.LocalReceiverCeremonyRequest{Phase:"read",Pins:*plan.OldReceiver,Successor:key.Public().(ed25519.PublicKey)}
  r,x:=callLocalReceiverCeremony(ctx,q);if x!=nil{return nil,x}
  cp,proof=r.Checkpoint,r.Proof
  old=ed25519.PublicKey(plan.OldReceiver.Controller);oldACKPublic=ed25519.PublicKey(plan.OldReceiver.ACKPublicKey);oldRecipient=plan.OldReceiver.Recipient
 }else{
  // Existing isolated root-owned fixtures use direct local storage only.
  if plan.OldReceiver!=nil{return nil,errors.New("dedicated receiver pins require local pipe ceremony")}
  pin,x:=candidateRead(filepath.Join(receiver,"controller.pub"),ed25519.PublicKeySize);if x!=nil||len(pin)!=ed25519.PublicKeySize{return nil,errors.New("old controller pin unavailable")}
  old=ed25519.PublicKey(pin)
  raw,x:=candidateRead(filepath.Join(receiver,"age.key"),256);if x!=nil{return nil,x}
  identity,x=age.ParseX25519Identity(strings.TrimSpace(string(raw)));if x!=nil{return nil,errors.New("old replica identity invalid")}
  seed,x:=candidateRead(filepath.Join(receiver,"ack.key"),ed25519.SeedSize);if x!=nil||len(seed)!=ed25519.SeedSize{return nil,errors.New("old replica ACK unavailable")}
  oldACK=ed25519.NewKeyFromSeed(seed);oldACKPublic=oldACK.Public().(ed25519.PublicKey);oldRecipient=identity.Recipient().String()
  store=filepath.Join(receiver,"store")
  cp,proof,x=sharedquota.ReadSealedStandbyHandover(store,old,identity,oldACKPublic);if x!=nil{return nil,x}
 }
 if _,e=sharedquota.NewSuccessorPrepareIntent(proof,old,key,time.Now());e!=nil{return nil,e}
 if recipient.String()==oldRecipient{return nil,errors.New("new replica recipient must differ")}
 // Application signer, former ACK, new ACK, node signing keys, host
 // pins and each transport key must remain separate capabilities.
 protected:=map[string]bool{}
 addApplication:=func(pub ed25519.PublicKey)error{
  k,x:=ssh.NewPublicKey(pub);if x!=nil{return x}
  id:=string(k.Marshal());if protected[id]{return errors.New("candidate application identities not independent")};protected[id]=true;return nil
 }
 for _,pub:=range []ed25519.PublicKey{key.Public().(ed25519.PublicKey),old,oldACKPublic,ed25519.PublicKey(plan.ACK)}{if e=addApplication(pub);e!=nil{return nil,e}}
 for _,n:=range cp.Ledger.Nodes{if e=addApplication(ed25519.PublicKey(n.PublicKey));e!=nil{return nil,e}}
 if local{oldTransport:=string(plan.OldReceiver.TransportKey);if protected[oldTransport]{return nil,errors.New("old receiver transport duplicates application identity")};protected[oldTransport]=true}
 replica,e:=readSuccessorPeer(dir,managerSuccessorTransportKey,plan.Replica);if e!=nil{return nil,e}
 runtime:=&managerSuccessorRuntime{dir:filepath.Join(dir,managerSuccessorJournalName),nodes:map[string]sharedquota.StandbySSHPeer{},replica:replica}
 for id,pin:=range plan.Nodes{
  if !federation.ID(id)||pin.User!="root"{return nil,errors.New("invalid candidate node pin")}
  p,x:=readSuccessorPeer(dir,managerSuccessorNodePrefix+id+".key",pin);if x!=nil{return nil,x};runtime.nodes[id]=p
 }
 if local{
  if e=verifyCandidatePeerSeal(dir,managerSuccessorTransportKey,replica.Signer.PublicKey(),key);e!=nil{return nil,e}
  for id,p:=range runtime.nodes{if e=verifyCandidatePeerSeal(dir,managerSuccessorNodePrefix+id+".key",p.Signer.PublicKey(),key);e!=nil{return nil,e}}
 }
 if e=runtime.validate(dir,cp.Ledger);e!=nil{return nil,e}
 protected[string(replica.HostKey.Marshal())]=true
 for _,p:=range runtime.nodes{protected[string(p.HostKey.Marshal())]=true}
 take:=func(p sharedquota.StandbySSHPeer)error{k:=string(p.Signer.PublicKey().Marshal());if protected[k]{return errors.New("candidate transport identity not independent")};protected[k]=true;return nil}
 if e=take(replica);e!=nil{return nil,e}
 for _,p:=range runtime.nodes{if e=take(p);e!=nil{return nil,e}}
 // Bind the owner-local pinned plan to the precise independently sealed
 // terminal proof before any network side effect. Exact retry only.
 seal,e:=sharedquota.Sign(candidateSeal{Purpose:"rovunet/candidate-custody/v1",Old:old,Proof:proof,Custody:plan},key);if e!=nil{return nil,e}
 if _,x:=os.Lstat(filepath.Join(dir,candidateSealName));os.IsNotExist(x){
  if requireSeal{return nil,errors.New("candidate custody seal missing")}
  for _,name:=range []string{candidateProofName,candidateCertName,candidateOutboxName,candidateBootstrapName,managerSuccessorJournalName}{
   if _,x=os.Lstat(filepath.Join(dir,name));!os.IsNotExist(x){return nil,errors.New("candidate custody seal missing beside staged state")}
  }
 }else if x!=nil{return nil,x}
 if e=candidatePut(dir,candidateSealName,seal);e!=nil{return nil,e}
 return &candidateCeremony{dir:dir,store:store,cp:cp,proof:proof,old:old,ack:ed25519.PublicKey(plan.ACK),oldACKPublic:oldACKPublic,ctx:ctx,key:key,oldACK:oldACK,oldIdentity:identity,recipient:recipient,plan:plan,runtime:runtime},nil
}

func (c *candidateCeremony) preparedCertificate()([]byte,error){
 var cp *sharedquota.StandbyCheckpoint
 var proof sharedquota.HandoverProof
 var cert []byte
 var e error
 if c.plan.OldReceiver!=nil{
  q:=sharedquota.LocalReceiverCeremonyRequest{Phase:"prepared",Pins:*c.plan.OldReceiver,Successor:c.key.Public().(ed25519.PublicKey)}
  r,x:=callLocalReceiverCeremony(c.ctx,q);if x!=nil{return nil,x}
  cp,proof,cert=r.Checkpoint,r.Proof,r.Certificate
 }else{
  cp,proof,cert,e=sharedquota.ReadPreparedStandbySuccessor(c.store,c.old,c.oldIdentity,c.oldACKPublic);if e!=nil{return nil,e}
 }
 a,e:=sharedquota.SuccessorGenesisHandoverJSON(c.proof,c.old);if e!=nil{return nil,e}
 b,e:=sharedquota.SuccessorGenesisHandoverJSON(proof,c.old);if e!=nil||!bytes.Equal(a,b)||cp.Digest!=c.cp.Digest{return nil,errors.New("prepared terminal checkpoint changed")}
 if len(cert)==0{return nil,os.ErrNotExist}
 return cert,nil
}
func (c *candidateCeremony) issueCertificate(intent []byte,evidence map[string]sharedquota.NodeFenceEvidence,now time.Time)([]byte,error){
 if c.plan.OldReceiver==nil{return sharedquota.PrepareStandbySuccessor(c.store,c.old,c.oldIdentity,c.oldACK,intent,evidence,now)}
 q:=sharedquota.LocalReceiverCeremonyRequest{Phase:"prepare",Pins:*c.plan.OldReceiver,Successor:c.key.Public().(ed25519.PublicKey),Intent:intent,Evidence:evidence}
 r,e:=callLocalReceiverCeremony(c.ctx,q);if e!=nil{return nil,e}
 a,e:=sharedquota.SuccessorGenesisHandoverJSON(c.proof,c.old);if e!=nil{return nil,e}
 b,e:=sharedquota.SuccessorGenesisHandoverJSON(r.Proof,c.old);if e!=nil||!bytes.Equal(a,b)||r.Checkpoint.Digest!=c.cp.Digest{return nil,errors.New("local prepared checkpoint changed")}
 return r.Certificate,nil
}
func (c *candidateCeremony) prepareNodes(ctx context.Context,cert []byte,send successorNodeTransport)(map[string]sharedquota.NodePreparedEvidence,error){
 evidence:=map[string]sharedquota.NodePreparedEvidence{}
 for _,n:=range c.cp.Ledger.Nodes{
  raw,e:=sharedquota.NewNodePrepareRequest(c.proof,c.old,cert,n.ID,c.key,time.Now());if e!=nil{return nil,e}
  reply,e:=c.runtime.send(ctx,n,raw,send);if e!=nil{return nil,e}
  evidence[n.ID]=sharedquota.NodePreparedEvidence{Request:raw,Receipt:reply}
 }
 if e:=sharedquota.VerifyAllNodePreparations(c.cp.Ledger,c.proof,c.old,cert,evidence,time.Now());e!=nil{return nil,e}
 return evidence,nil
}

// Phase one may irreversibly fence the prior writer, but cannot publish a
// new feed, reserve quota, or activate the candidate. It requires the
// locally retained terminal seal, not a ping/timeout/typed confirmation.
func prepareCandidate(ctx context.Context,dir,receiver string,send successorNodeTransport)error{
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return e};defer unlock()
 if _,e=os.Lstat(filepath.Join(dir,managerSuccessorProfileName));!os.IsNotExist(e){return errors.New("candidate profile already published or unavailable")}
 c,e:=readCandidateCeremony(ctx,dir,receiver,false);if e!=nil{return e}
 cert,e:=c.preparedCertificate()
 if os.IsNotExist(e){
  fences:=map[string]sharedquota.NodeFenceEvidence{}
  for _,n:=range c.cp.Ledger.Nodes{
   raw,x:=sharedquota.NewNodeFenceRequest(c.proof,c.old,n.ID,c.key,time.Now());if x!=nil{return x}
   reply,x:=c.runtime.send(ctx,n,raw,send);if x!=nil{return x}
   ev:=sharedquota.NodeFenceEvidence{Request:raw,Receipt:reply}
   if x=sharedquota.VerifyNodeFenceEvidence(c.proof,c.old,n,ev,time.Now());x!=nil{return x};fences[n.ID]=ev
  }
  now:=time.Now();intent,x:=sharedquota.NewSuccessorPrepareIntent(c.proof,c.old,c.key,now);if x!=nil{return x}
  cert,e=c.issueCertificate(intent,fences,now)
 }
 if e!=nil{return e}
 if _,e=c.prepareNodes(ctx,cert,send);e!=nil{return e}
 raw,e:=sharedquota.SuccessorGenesisHandoverJSON(c.proof,c.old);if e!=nil{return e}
 if e=candidatePut(dir,candidateProofName,raw);e!=nil{return e}
 return candidatePut(dir,candidateCertName,cert)
}

// The owner locally provisions the independent replica and each node's new
// replica pins between phases. No owner secret is transmitted by the
// command. First durable genesis ACK, then exact roster-wide activation,
// then the operational profile; last publication is no-replace.
func bootstrapCandidate(ctx context.Context,dir,receiver string,prepare,activate successorNodeTransport)error{
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return e};defer unlock()
 if _,e=os.Lstat(filepath.Join(dir,managerSuccessorProfileName));e==nil{
  _,e=loadManagerSuccessor(dir);return e
 }else if !os.IsNotExist(e){return e}
 c,e:=readCandidateCeremony(ctx,dir,receiver,true);if e!=nil{return e}
 cert,e:=c.preparedCertificate();if e!=nil{return e}
 published,e:=candidateRead(filepath.Join(dir,candidateCertName),sharedquota.MaxWire);if e!=nil||!bytes.Equal(published,cert){return errors.New("phase one certificate not published")}
 proofJSON,e:=sharedquota.SuccessorGenesisHandoverJSON(c.proof,c.old);if e!=nil{return e}
 published,e=candidateRead(filepath.Join(dir,candidateProofName),sharedquota.MaxWire);if e!=nil||!bytes.Equal(published,proofJSON){return errors.New("phase one proof not published")}
 outbox,bootstrap:=filepath.Join(dir,candidateOutboxName),filepath.Join(dir,candidateBootstrapName)
 for _,p:=range []string{outbox,bootstrap,c.runtime.dir}{
  if e=secureDirectory(p);e!=nil{return e}
 }
 if e=candidateSyncDir(dir);e!=nil{return e}
 // An existing exact outbox is reusable even if the preparation receipts
 // are no longer fresh. For a first send, obtain fresh receipts.
 evidence,e:=c.prepareNodes(ctx,cert,prepare);if e!=nil{return e}
 digest,e:=sharedquota.ReplicateSuccessorGenesis(ctx,c.runtime.replica,outbox,bootstrap,c.cp.Ledger,c.proof,c.old,cert,evidence,c.key,c.recipient,c.ack,time.Now());if e!=nil{return e}
 ack,e:=sharedquota.ReadSuccessorBootstrapACK(bootstrap,c.cp.Ledger,c.proof,c.old,cert,c.recipient,c.ack,digest);if e!=nil{return e}
 epoch,e:=sharedquota.NewSuccessorEpoch(c.proof,c.old,cert,c.recipient,c.ack,digest,ack);if e!=nil{return e}
 j:=sharedquota.SuccessorEpochJournal{Epoch:epoch,Signer:c.key}
 if e=j.Init(c.runtime.dir,bootstrap,c.cp.Ledger);e!=nil{return e}
 recorded,e:=j.ActivationRecorded(c.runtime.dir);if e!=nil{return e}
 if !recorded{
  ev:=map[string]sharedquota.NodeActivatedEvidence{}
  for _,n:=range c.cp.Ledger.Nodes{
   raw,x:=epoch.NewNodeActivationRequest(n.ID,c.key,time.Now());if x!=nil{return x}
   reply,x:=c.runtime.send(ctx,n,raw,activate);if x!=nil{return x}
   ev[n.ID]=sharedquota.NodeActivatedEvidence{Request:raw,Receipt:reply}
  }
  if e=j.ActivateNodeAuthority(c.runtime.dir,ev,time.Now());e!=nil{return e}
 }
 if e=j.CheckOperationalAuthority(c.runtime.dir);e!=nil{return e}
 profile:=managerSuccessorProfile{Version:1,Purpose:managerSuccessorPurpose,Old:c.old,Proof:c.proof,Certificate:cert,GenesisDigest:digest,GenesisACK:ack,Recipient:c.plan.Recipient,ACK:c.ack,Replica:c.plan.Replica,Nodes:c.plan.Nodes,TransportSealed:c.plan.OldReceiver!=nil}
 raw,e:=sharedquota.Sign(profile,c.key);if e!=nil{return e}
 return candidatePut(dir,managerSuccessorProfileName,raw)
}

func newCandidateCeremonyCommand(dir *string,phase string)*cobra.Command{
 var confirm string
 cmd:=&cobra.Command{Use:"standby-candidate-"+phase+"-preview",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  switch phase{
  case "init":
   if confirm!="create-candidate-key-only"{return errors.New("explicit candidate key creation confirmation required")}
   pub,e:=initCandidate(c.Context(),*dir);if e!=nil{return e}
   fmt.Fprintln(c.OutOrStdout(),base64.StdEncoding.EncodeToString(pub))
  case "prepare":
   if confirm!="fence-certified-handover"{return errors.New("explicit planned fence confirmation required")}
   if e:=prepareCandidate(c.Context(),*dir,"",sharedquota.SendSuccessorPreparation);e!=nil{return e}
   fmt.Fprintln(c.OutOrStdout(),"All nodes fenced and prepared. Provision independent successor replica and node pins locally. No new writer yet.")
  case "bootstrap":
   if confirm!="activate-certified-successor"{return errors.New("explicit certified candidate activation confirmation required")}
   if e:=bootstrapCandidate(c.Context(),*dir,"",sharedquota.SendSuccessorPreparation,sharedquota.SendSuccessorNode);e!=nil{return e}
   fmt.Fprintln(c.OutOrStdout(),"Candidate authority and profile verified. First sync must durably reset health before publication.")
  default:return errors.New("invalid ceremony phase")
  }
  return nil
 }}
 cmd.Flags().StringVar(&confirm,"confirm","","Explicitly accept this irreversible planned handover phase")
 return cmd
}
