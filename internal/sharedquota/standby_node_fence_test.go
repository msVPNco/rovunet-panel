//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/json"
 "os"
 "path/filepath"
 "testing"
 "time"

 "filippo.io/age"
)

func TestStandbyNodeFenceEveryNodeAndExactProof(t *testing.T){
 if os.Getenv("ROVUNET_ISOLATED_STANDBY_SSH")=="1"{
  if os.Geteuid()!=0{t.Fatal("requires isolated root fixture")}
  for _,ns:=range []string{"mnt","net"}{
   own,x:=os.Readlink("/proc/self/ns/"+ns);init,y:=os.Readlink("/proc/1/ns/"+ns)
   if x!=nil||y!=nil||own==init{t.Fatal("fixture is not isolated")}
  }
  t.Setenv("TMPDIR","/root")
 }
 f:=makeStandbyTransportFixture(t,filepath.Join(t.TempDir(),"receiver"))
 np,nk,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 f.ledger.Node(f.node).PublicKey=np
 rp,rk,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 retired:=Node{ID:ID(),Host:"192.0.2.2",Port:22,SSHKey:"/fixture/key2",KnownHosts:"/fixture/hosts2",PublicKey:rp}
 if e=f.ledger.AddNode(retired);e!=nil{t.Fatal(e)}
 if e=f.ledger.Retire(retired.ID);e!=nil{t.Fatal(e)}
 successor,sk,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 ctx:=context.Background();dir:=primaryFixtureDir(t,f.ledger);storeDir:=filepath.Join(f.dir,"store")
 p:=PrimaryReplica{Controller:f.key,Recipient:f.identity.Recipient(),Standby:f.standby,Deliver:primaryFixtureDelivery(f),
  DeliverHandover:func(_ context.Context,proposal []byte)([]byte,error){
   frame,e:=standbyHandoverFrame(proposal);if e!=nil{return nil,e}
   var out bytes.Buffer
   if e=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(frame),&out);e!=nil{return nil,e}
   return out.Bytes(),nil
  }}
 if e=p.Init(dir);e!=nil{t.Fatal(e)}
 if e=p.Commit(ctx,dir,f.ledger,f.ledger);e!=nil{t.Fatal(e)}
 if _,_,e=ReadSealedStandbyHandover(storeDir,f.controller,f.identity,f.standby);e==nil{t.Fatal("unsealed checkpoint became handover proof")}
 if e=p.Freeze(ctx,dir);e!=nil{t.Fatal(e)}
 if _,e=p.Handover(ctx,dir,successor);e!=nil{t.Fatal(e)}
 cp,proof,e:=ReadSealedStandbyHandover(storeDir,f.controller,f.identity,f.standby);if e!=nil{t.Fatal(e)}
 now:=time.Now()
 if _,e=NewNodeFenceRequest(proof,f.controller,f.node,f.key,now);e==nil{t.Fatal("old signer impersonated successor")}
 bad:=proof;bad.Seal=append([]byte(nil),proof.Seal...);bad.Seal[len(bad.Seal)-1]^=1
 if _,e=NewNodeFenceRequest(bad,f.controller,f.node,sk,now);e==nil{t.Fatal("tampered proof accepted")}
 request,e:=NewNodeFenceRequest(proof,f.controller,f.node,sk,now);if e!=nil{t.Fatal(e)}
 makeDir:=func()string{t.Helper();d:=filepath.Join(t.TempDir(),"node");if e:=os.Mkdir(d,0700);e!=nil{t.Fatal(e)};return d}
 nd:=makeDir();wrong:=makeDir();rd:=makeDir()
 if _,e=FenceNode(nd,request,f.controller,f.node,nk,now);e==nil{t.Fatal("request supplied its own standby trust")}
 if e=RequireNodeUnfenced(nd);e!=nil{t.Fatal("rejected fence left marker",e)}
 if e=PinNodeStandby(wrong,f.controller,f.node,f.identity.Recipient(),rp);e!=nil{t.Fatal(e)}
 if _,e=FenceNode(wrong,request,f.controller,f.node,nk,now);e==nil{t.Fatal("mismatched local ACK pin accepted")}
 if e=PinNodeStandby(nd,f.controller,f.node,f.identity.Recipient(),f.standby);e!=nil{t.Fatal(e)}
 if e=PinNodeStandby(nd,f.controller,f.node,f.identity.Recipient(),f.standby);e!=nil{t.Fatal("identical pin retry failed",e)}
 if e=PinNodeStandby(nd,f.controller,f.node,f.identity.Recipient(),rp);e==nil{t.Fatal("pin replaced")}
 if _,e=FenceNode(nd,request,f.controller,retired.ID,nk,now);e==nil{t.Fatal("wrong node accepted")}
 if _,e=FenceNode(nd,request,f.controller,f.node,nk,now.Add(3*time.Minute));e==nil{t.Fatal("stale fence accepted")}
 if _,e=FenceNode(nd,request,f.controller,f.node,sk,now);e==nil{t.Fatal("successor acted as node signer")}
 if e=RequireNodeUnfenced(nd);e!=nil{t.Fatal("failed requests left marker",e)}
 receipt,e:=FenceNode(nd,request,f.controller,f.node,nk,now);if e!=nil{t.Fatal(e)}
 marker:=filepath.Join(nd,NodeFenceName)
 saved,e:=os.ReadFile(marker);if e!=nil||!bytes.Equal(saved,request){t.Fatal("fence not durably stored",e)}
 if e=RequireNodeUnfenced(nd);e==nil{t.Fatal("old authority not fenced")}
 ev:=map[string]NodeFenceEvidence{f.node:{Request:request,Receipt:receipt}}
 if e=VerifyAllNodeFences(cp.Ledger,proof,f.controller,ev,now);e==nil{t.Fatal("retired node omitted")}
 fake:=append([]byte(nil),receipt...);fake[len(fake)-1]^=1
 if e=VerifyNodeFenceEvidence(proof,f.controller,*cp.Ledger.Node(f.node),NodeFenceEvidence{Request:request,Receipt:fake},now);e==nil{t.Fatal("tampered node receipt accepted")}
 if e=PinNodeStandby(rd,f.controller,retired.ID,f.identity.Recipient(),f.standby);e!=nil{t.Fatal(e)}
 rr,e:=NewNodeFenceRequest(proof,f.controller,retired.ID,sk,now);if e!=nil{t.Fatal(e)}
 re,e:=FenceNode(rd,rr,f.controller,retired.ID,rk,now);if e!=nil{t.Fatal(e)}
 ev[retired.ID]=NodeFenceEvidence{Request:rr,Receipt:re}
 if e=VerifyAllNodeFences(cp.Ledger,proof,f.controller,ev,now);e!=nil{t.Fatal(e)}
 another:=*cp.Ledger;another.Accounts=append([]Account(nil),cp.Ledger.Accounts...);another.Accounts[0].Revision++
 if e=VerifyAllNodeFences(&another,proof,f.controller,ev,now);e==nil{t.Fatal("non-terminal ledger accepted")}
 if e=VerifyAllNodeFences(cp.Ledger,proof,f.controller,ev,now.Add(3*time.Minute));e==nil{t.Fatal("stale all-node evidence accepted")}
 fresh,e:=NewNodeFenceRequest(proof,f.controller,f.node,sk,now.Add(time.Second));if e!=nil{t.Fatal(e)}
 if e=VerifyNodeFenceEvidence(proof,f.controller,*cp.Ledger.Node(f.node),NodeFenceEvidence{Request:fresh,Receipt:receipt},now.Add(time.Second));e==nil{t.Fatal("old receipt satisfied a new challenge")}
 retry,e:=FenceNode(nd,fresh,f.controller,f.node,nk,now.Add(time.Second));if e!=nil{t.Fatal(e)}
 ev[f.node]=NodeFenceEvidence{Request:fresh,Receipt:retry}
 if e=VerifyAllNodeFences(cp.Ledger,proof,f.controller,ev,now.Add(time.Second));e!=nil{t.Fatal(e)}
 if got,e:=os.ReadFile(marker);e!=nil||!bytes.Equal(got,saved){t.Fatal("retry replaced first fence",e)}
 a:=cp.Ledger.Account(f.account)
 if a.AvailableGB()!=3||a.Token!=f.ledger.Account(f.account).Token||a.Period!=f.ledger.Account(f.account).Period{t.Fatal("fence released escrow or changed account")}
 // Prepare successor identity only after the terminal standby has collected
 // precisely the complete set of fresh fences. Keys are synthetic fixture
 // keys; this ceremony cannot enable an operational writer.
 seed,e:=os.ReadFile(filepath.Join(f.dir,"ack.key"));if e!=nil{t.Fatal(e)}
 ack:=ed25519.NewKeyFromSeed(seed)
 if _,e=NewSuccessorPrepareIntent(proof,f.controller,f.key,now);e==nil{t.Fatal("old signer prepared successor")}
 intent,e:=NewSuccessorPrepareIntent(proof,f.controller,sk,now);if e!=nil{t.Fatal(e)}
 if _,e=PrepareStandbySuccessor(storeDir,f.controller,f.identity,ack,intent,map[string]NodeFenceEvidence{f.node:ev[f.node]},now);e==nil{t.Fatal("missing retired fence authorized preparation")}
 if _,e=PrepareStandbySuccessor(storeDir,f.controller,f.identity,ack,intent,ev,now.Add(4*time.Minute));e==nil{t.Fatal("stale fence set authorized preparation")}
 if _,e=PrepareStandbySuccessor(storeDir,f.controller,f.identity,f.key,intent,ev,now);e==nil{t.Fatal("old identity issued standby certificate")}
 preparePath:=filepath.Join(storeDir,standbySuccessorPrepareName)
 if _,e=os.Lstat(preparePath);!os.IsNotExist(e){t.Fatal("rejected requests wrote preparation")}
 if _,_,_,e=ReadPreparedStandbySuccessor(storeDir,f.controller,f.identity,f.standby);e==nil{t.Fatal("unprepared checkpoint read as prepared")}
 cert,e:=PrepareStandbySuccessor(storeDir,f.controller,f.identity,ack,intent,ev,now.Add(time.Second));if e!=nil{t.Fatal(e)}
 if recovered,recoveredProof,exact,e:=ReadPreparedStandbySuccessor(storeDir,f.controller,f.identity,f.standby);e!=nil||recovered.Digest!=cp.Digest||proofDigest(recoveredProof)!=proofDigest(proof)||!bytes.Equal(exact,cert){t.Fatal("restart did not recover exact certificate and checkpoint",e)}

 c,e:=verifySuccessorCertificate(cert,proof,f.controller)
 if e!=nil||c.Controller!=cp.Ledger.Controller||len(c.Roster)!=2||!bytes.Equal(c.Successor,successor){t.Fatal("certificate changed logical identity or roster",e)}
 if again,e:=PrepareStandbySuccessor(storeDir,f.controller,f.identity,ack,intent,ev,now.Add(4*time.Minute));e!=nil||!bytes.Equal(again,cert){t.Fatal("lost response not recoverable by exact retry",e)}
 otherIntent,e:=NewSuccessorPrepareIntent(proof,f.controller,sk,now.Add(time.Second));if e!=nil{t.Fatal(e)}
 if _,e=PrepareStandbySuccessor(storeDir,f.controller,f.identity,ack,otherIntent,ev,now);e==nil{t.Fatal("retained preparation overwritten")}
 corruptCert:=append([]byte(nil),cert...);corruptCert[len(corruptCert)-1]^=1
 if _,e=NewNodePrepareRequest(proof,f.controller,corruptCert,f.node,sk,now);e==nil{t.Fatal("tampered cert accepted")}
 p1,e:=NewNodePrepareRequest(proof,f.controller,cert,f.node,sk,now);if e!=nil{t.Fatal(e)}
 if _,e=PrepareNodeSuccessor(wrong,p1,f.controller,f.node,nk,now);e==nil{t.Fatal("node without prior fence prepared")}
 if _,e=PrepareNodeSuccessor(nd,p1,f.controller,f.node,rk,now);e==nil{t.Fatal("wrong node signing pin accepted")}
 if _,e=PrepareNodeSuccessor(nd,p1,f.controller,f.node,nk,now.Add(4*time.Minute));e==nil{t.Fatal("stale node prepare challenge accepted")}
 pa,e:=PrepareNodeSuccessor(nd,p1,f.controller,f.node,nk,now);if e!=nil{t.Fatal(e)}
 prepared:=map[string]NodePreparedEvidence{f.node:{Request:p1,Receipt:pa}}
 if e=VerifyAllNodePreparations(cp.Ledger,proof,f.controller,cert,prepared,now);e==nil{t.Fatal("retired node preparation omitted")}
 p2,e:=NewNodePrepareRequest(proof,f.controller,cert,retired.ID,sk,now);if e!=nil{t.Fatal(e)}
 pb,e:=PrepareNodeSuccessor(rd,p2,f.controller,retired.ID,rk,now);if e!=nil{t.Fatal(e)}
 prepared[retired.ID]=NodePreparedEvidence{Request:p2,Receipt:pb}
 if e=VerifyAllNodePreparations(cp.Ledger,proof,f.controller,cert,prepared,now);e!=nil{t.Fatal(e)}
 if e=VerifyAllNodePreparations(&another,proof,f.controller,cert,prepared,now);e==nil{t.Fatal("mutated ledger accepted")}
 // A new nonce can recover a lost node response, never replace the first record.
 nmarker:=filepath.Join(nd,NodeSuccessorPrepareName)
 retained,e:=os.ReadFile(nmarker);if e!=nil||!bytes.Equal(retained,p1){t.Fatal("node preparation not retained",e)}
 p3,e:=NewNodePrepareRequest(proof,f.controller,cert,f.node,sk,now.Add(time.Second));if e!=nil{t.Fatal(e)}
 prepared[f.node]=NodePreparedEvidence{Request:p3,Receipt:pa}
 if e=VerifyAllNodePreparations(cp.Ledger,proof,f.controller,cert,prepared,now);e==nil{t.Fatal("replayed preparation receipt accepted")}
 pc,e:=PrepareNodeSuccessor(nd,p3,f.controller,f.node,nk,now.Add(time.Second));if e!=nil{t.Fatal(e)}
 prepared[f.node]=NodePreparedEvidence{Request:p3,Receipt:pc}
 if e=VerifyAllNodePreparations(cp.Ledger,proof,f.controller,cert,prepared,now.Add(time.Second));e!=nil{t.Fatal(e)}
 if e=VerifyAllNodePreparations(cp.Ledger,proof,f.controller,cert,prepared,now.Add(4*time.Minute));e==nil{t.Fatal("stale prepared receipts accepted")}
 if got,e:=os.ReadFile(nmarker);e!=nil||!bytes.Equal(got,retained){t.Fatal("node retry replaced record",e)}
 if e=RequireNodeUnfenced(nd);e==nil{t.Fatal("preparation enabled regular agent")}
 // Bootstrap a separate independent replica, without making either host a
 // writer. The first epoch-one checkpoint extends the terminal highwater
 // while preserving the original controller and every account/escrow byte.
 newIdentity,e:=age.GenerateX25519Identity();if e!=nil{t.Fatal(e)}
 newACK,newACKKey,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 genesisTime:=now.Add(time.Second)
 if _,_,e=SealSuccessorGenesis(cp.Ledger,proof,f.controller,cert,prepared,f.key,newIdentity.Recipient(),newACK,genesisTime);e==nil{t.Fatal("old signer bootstrapped successor epoch")}
 if _,_,e=SealSuccessorGenesis(cp.Ledger,proof,f.controller,cert,prepared,sk,f.identity.Recipient(),newACK,genesisTime);e==nil{t.Fatal("old encryption identity reused")}
 for _,badACK:=range []ed25519.PublicKey{f.controller,f.standby,successor,np,rp}{
  if _,_,e=SealSuccessorGenesis(cp.Ledger,proof,f.controller,cert,prepared,sk,newIdentity.Recipient(),badACK,genesisTime);e==nil{t.Fatal("non-independent successor ACK pin accepted")}
 }
 if _,_,e=SealSuccessorGenesis(&another,proof,f.controller,cert,prepared,sk,newIdentity.Recipient(),newACK,genesisTime);e==nil{t.Fatal("non-terminal ledger bootstrapped")}
 if _,_,e=SealSuccessorGenesis(cp.Ledger,proof,f.controller,cert,map[string]NodePreparedEvidence{f.node:prepared[f.node]},sk,newIdentity.Recipient(),newACK,genesisTime);e==nil{t.Fatal("missing retired preparation bootstrapped")}
 wire,digest,e:=SealSuccessorGenesis(cp.Ledger,proof,f.controller,cert,prepared,sk,newIdentity.Recipient(),newACK,genesisTime);if e!=nil{t.Fatal(e)}
 exerciseSuccessorGenesisTransport(t,cp.Ledger,proof,f.controller,cert,prepared,sk,newIdentity,newACKKey,genesisTime,makeDir)
 replicaDir:=makeDir()
 if _,e=AcceptSuccessorGenesis(replicaDir,wire,proof,f.controller,cert,newIdentity,newACKKey,genesisTime.Add(4*time.Minute));e==nil{t.Fatal("stale genesis accepted on fresh receiver")}
 if _,e=AcceptSuccessorGenesis(replicaDir,wire,proof,f.controller,cert,f.identity,newACKKey,genesisTime);e==nil{t.Fatal("wrong recipient accepted")}
 if _,e=AcceptSuccessorGenesis(replicaDir,wire,proof,f.controller,cert,newIdentity,rk,genesisTime);e==nil{t.Fatal("wrong ACK key accepted")}
 altered:=append([]byte(nil),wire...);altered[len(altered)-1]^=1
 if _,e=AcceptSuccessorGenesis(replicaDir,altered,proof,f.controller,cert,newIdentity,newACKKey,genesisTime);e==nil{t.Fatal("tampered ciphertext accepted")}
 if _,e=AcceptSuccessorGenesis(storeDir,wire,proof,f.controller,cert,newIdentity,newACKKey,genesisTime);e==nil{t.Fatal("old terminal store overwritten")}
 if _,e=os.Stat(filepath.Join(replicaDir,successorGenesisName));!os.IsNotExist(e){t.Fatal("rejected genesis wrote state",e)}
 if _,_,e=ReadSuccessorGenesis(replicaDir,proof,f.controller,cert,newIdentity,newACK);e==nil{t.Fatal("uninitialized receiver yielded genesis")}
 genesisACK,e:=AcceptSuccessorGenesis(replicaDir,wire,proof,f.controller,cert,newIdentity,newACKKey,genesisTime);if e!=nil{t.Fatal(e)}
 if e=VerifySuccessorGenesisACK(genesisACK,proof,f.controller,cert,newIdentity.Recipient(),newACK,digest);e!=nil{t.Fatal(e)}
 if e=VerifySuccessorGenesisACK(genesisACK,proof,f.controller,cert,newIdentity.Recipient(),newACK,cp.Digest);e==nil{t.Fatal("ACK accepted for old digest")}
 recoveredGenesis,recoveredACK,e:=ReadSuccessorGenesis(replicaDir,proof,f.controller,cert,newIdentity,newACK)
 if e!=nil||recoveredGenesis.Sequence!=cp.Sequence+1||recoveredGenesis.Digest!=digest||!bytes.Equal(genesisACK,recoveredACK){t.Fatal("genesis restart did not recover exact ACK",e)}
 before, e:=json.Marshal(cp.Ledger);if e!=nil{t.Fatal(e)}
 after,e:=json.Marshal(recoveredGenesis.Ledger)
 if e!=nil||!bytes.Equal(before,after)||recoveredGenesis.Ledger.Controller!=BindingID(f.controller)||recoveredGenesis.Ledger.Controller==BindingID(successor){t.Fatal("ledger identity or escrow changed",e)}
 wire2,digest2,e:=SealSuccessorGenesis(cp.Ledger,proof,f.controller,cert,prepared,sk,newIdentity.Recipient(),newACK,genesisTime)
 if e!=nil||digest2!=digest||bytes.Equal(wire,wire2){t.Fatal("randomized exact retry mismatch",e)}
 if ack2,e:=AcceptSuccessorGenesis(replicaDir,wire2,proof,f.controller,cert,newIdentity,newACKKey,genesisTime.Add(4*time.Minute));e!=nil||!bytes.Equal(ack2,genesisACK){t.Fatal("lost response not recoverable",e)}
 conflictingWire,conflictingDigest,e:=SealSuccessorGenesis(cp.Ledger,proof,f.controller,cert,prepared,sk,newIdentity.Recipient(),newACK,genesisTime.Add(time.Second))
 if e!=nil||conflictingDigest==digest{t.Fatal("fixture conflicting signed genesis",e)}
 if _,e=AcceptSuccessorGenesis(replicaDir,conflictingWire,proof,f.controller,cert,newIdentity,newACKKey,genesisTime.Add(time.Second));e==nil{t.Fatal("conflicting genesis overwritten")}
 if e=InitStandbyStore(replicaDir,successor,newIdentity,newACK);e==nil{t.Fatal("ordinary epoch-zero receiver adopted genesis")}
 candidateDir:=makeDir()
 if e=VerifySuccessorBootstrapACK(candidateDir,cp.Ledger,proof,f.controller,cert,newIdentity.Recipient(),newACK,digest);e==nil{t.Fatal("missing candidate receipt marker verified")}
 if e=RecordSuccessorBootstrapACK(candidateDir,cp.Ledger,proof,f.controller,cert,f.key,newIdentity.Recipient(),newACK,digest,genesisACK);e==nil{t.Fatal("old signer bootstrapped candidate")}
 if e=RecordSuccessorBootstrapACK(candidateDir,&another,proof,f.controller,cert,sk,newIdentity.Recipient(),newACK,digest,genesisACK);e==nil{t.Fatal("non-terminal ledger bootstrapped candidate")}
 if e=RecordSuccessorBootstrapACK(candidateDir,cp.Ledger,proof,f.controller,cert,sk,newIdentity.Recipient(),newACK,cp.Digest,genesisACK);e==nil{t.Fatal("wrong genesis digest bootstrapped candidate")}
 if e=RecordSuccessorBootstrapACK(replicaDir,cp.Ledger,proof,f.controller,cert,sk,newIdentity.Recipient(),newACK,digest,genesisACK);e==nil{t.Fatal("candidate adopted replica directory")}
 if e=RecordSuccessorBootstrapACK(candidateDir,cp.Ledger,proof,f.controller,cert,sk,newIdentity.Recipient(),newACK,digest,genesisACK);e!=nil{t.Fatal(e)}
 if e=RecordSuccessorBootstrapACK(candidateDir,cp.Ledger,proof,f.controller,cert,sk,newIdentity.Recipient(),newACK,digest,genesisACK);e!=nil{t.Fatal("exact bootstrap retry failed",e)}
 if e=VerifySuccessorBootstrapACK(candidateDir,cp.Ledger,proof,f.controller,cert,newIdentity.Recipient(),newACK,digest);e!=nil{t.Fatal("bootstrap restart verification failed",e)}
 if e=VerifySuccessorBootstrapACK(candidateDir,&another,proof,f.controller,cert,newIdentity.Recipient(),newACK,digest);e==nil{t.Fatal("changed ledger passed bootstrap gate")}
 // The node must separately pin the NEW independent ACK identity locally.
 // Activation alone does not permit any ordinary grant management, and
 // readiness must actually invoke the strict runtime check.
 {
  epoch,err:=NewSuccessorEpoch(proof,f.controller,cert,newIdentity.Recipient(),newACK,digest,genesisACK);if err!=nil{t.Fatal(err)}
  req,err:=epoch.NewNodeActivationRequest(f.node,sk,genesisTime);if err!=nil{t.Fatal(err)}
  if _,err=ActivateNodeSuccessor(nd,req,f.controller,f.node,nk,genesisTime);err==nil{t.Fatal("wire supplied replica trust")}
  if err=PinNodeSuccessorReplica(nd,f.controller,f.node,np,f.identity.Recipient(),newACK,genesisTime);err==nil{t.Fatal("accepted old replica recipient")}
  if err=PinNodeSuccessorReplica(nd,f.controller,f.node,rp,newIdentity.Recipient(),newACK,genesisTime);err==nil{t.Fatal("accepted wrong node identity")}
  if err=PinNodeSuccessorReplica(nd,f.controller,f.node,np,newIdentity.Recipient(),newACK,genesisTime);err!=nil{t.Fatal(err)}
  if err=PinNodeSuccessorReplica(nd,f.controller,f.node,np,newIdentity.Recipient(),f.standby,genesisTime);err==nil{t.Fatal("accepted non-independent pin")}
  anotherIdentity,err:=age.GenerateX25519Identity();if err!=nil{t.Fatal(err)}
  if err=PinNodeSuccessorReplica(nd,f.controller,f.node,np,anotherIdentity.Recipient(),newACK,genesisTime);err==nil{t.Fatal("replaced independently pinned recipient")}
  ready,err:=epoch.NewNodeReadinessRequest(f.node,sk,genesisTime);if err!=nil{t.Fatal(err)}
  checks:=0
  check:=func()error{checks++;return nil}
  if _,err=NodeSuccessorReadiness(nd,ready,f.controller,f.node,nk,check,genesisTime);err==nil||checks!=0{t.Fatal("readiness before durable activation")}
  if _,err=ActivateNodeSuccessor(nd,req,f.controller,f.node,nk,genesisTime.Add(4*time.Minute));err==nil{t.Fatal("stale activation accepted")}
  if _,err=epoch.NewNodeActivationRequest(f.node,f.key,genesisTime);err==nil{t.Fatal("old signer activated node")}
  // A second independent replica could produce an otherwise valid ACK,
  // but it has not been independently pinned on this node.
  foreignPub,foreignKey,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
  c,pins,err:=successorGenesisPins(proof,f.controller,cert,anotherIdentity.Recipient(),foreignPub);if err!=nil{t.Fatal(err)}
  foreignACK,err:=Sign(successorGenesisACKFor(c,pins,cert,digest),foreignKey);if err!=nil{t.Fatal(err)}
  foreignEpoch,err:=NewSuccessorEpoch(proof,f.controller,cert,anotherIdentity.Recipient(),foreignPub,digest,foreignACK);if err!=nil{t.Fatal(err)}
  foreignReq,err:=foreignEpoch.NewNodeActivationRequest(f.node,sk,genesisTime);if err!=nil{t.Fatal(err)}
  if _,err=ActivateNodeSuccessor(nd,foreignReq,f.controller,f.node,nk,genesisTime);err==nil{t.Fatal("foreign replica ACK activated node")}
  receipt,err:=ActivateNodeSuccessor(nd,req,f.controller,f.node,nk,genesisTime);if err!=nil{t.Fatal(err)}
  ev:=map[string]NodeActivatedEvidence{f.node:{Request:req,Receipt:receipt}}
  if err=epoch.VerifyAllNodeActivations(cp.Ledger,ev,genesisTime);err==nil{t.Fatal("missing retired activation accepted")}
  if err=PinNodeSuccessorReplica(rd,f.controller,retired.ID,rp,newIdentity.Recipient(),newACK,genesisTime);err!=nil{t.Fatal(err)}
  retiredReq,err:=epoch.NewNodeActivationRequest(retired.ID,sk,genesisTime);if err!=nil{t.Fatal(err)}
  retiredReceipt,err:=ActivateNodeSuccessor(rd,retiredReq,f.controller,retired.ID,rk,genesisTime);if err!=nil{t.Fatal(err)}
  ev[retired.ID]=NodeActivatedEvidence{Request:retiredReq,Receipt:retiredReceipt}
  if err=epoch.VerifyAllNodeActivations(cp.Ledger,ev,genesisTime);err!=nil{t.Fatal(err)}
  if err=epoch.VerifyAllNodeActivations(&another,ev,genesisTime);err==nil{t.Fatal("changed genesis ledger accepted")}
  if err=epoch.VerifyAllNodeActivations(cp.Ledger,ev,genesisTime.Add(4*time.Minute));err==nil{t.Fatal("stale activation receipts accepted")}
  if _,err=epoch.NewNodeReadinessRequest(retired.ID,sk,genesisTime);err==nil{t.Fatal("retired node requested readiness")}
  marker:=filepath.Join(nd,NodeSuccessorActivationName)
  prior,err:=os.ReadFile(marker);if err!=nil||!bytes.Equal(prior,req){t.Fatal("activation marker not retained",err)}
  fresh,err:=epoch.NewNodeActivationRequest(f.node,sk,genesisTime.Add(time.Second));if err!=nil{t.Fatal(err)}
  ev[f.node]=NodeActivatedEvidence{Request:fresh,Receipt:receipt}
  if err=epoch.VerifyAllNodeActivations(cp.Ledger,ev,genesisTime);err==nil{t.Fatal("receipt replay accepted")}
  receipt,err=ActivateNodeSuccessor(nd,fresh,f.controller,f.node,nk,genesisTime.Add(time.Second));if err!=nil{t.Fatal(err)}
  ev[f.node]=NodeActivatedEvidence{Request:fresh,Receipt:receipt}
  if err=epoch.VerifyAllNodeActivations(cp.Ledger,ev,genesisTime.Add(time.Second));err!=nil{t.Fatal(err)}
  if got,err:=os.ReadFile(marker);err!=nil||!bytes.Equal(prior,got){t.Fatal("retry replaced activation",err)}
  if _,err=NodeSuccessorReadiness(nd,ready,f.controller,f.node,nk,func()error{return os.ErrInvalid},genesisTime);err==nil{t.Fatal("failed actual readiness produced receipt")}
  report,err:=NodeSuccessorReadiness(nd,ready,f.controller,f.node,nk,check,genesisTime);if err!=nil||checks!=1||epoch.VerifyNodeReadiness(f.node,ready,report,genesisTime)!=nil{t.Fatal("actual successor readiness not proven",err)}
  if epoch.VerifyNodeReadiness(f.node,ready,receipt,genesisTime)==nil{t.Fatal("activation mistaken for readiness")}
  pinPath:=filepath.Join(nd,NodeSuccessorPinName)
  if err=os.Rename(pinPath,pinPath+".lost");err!=nil{t.Fatal(err)}
  if _,err=NodeSuccessorReadiness(nd,ready,f.controller,f.node,nk,check,genesisTime);err==nil||checks!=1{t.Fatal("lost pin opened readiness")}
  if err=PinNodeSuccessorReplica(nd,f.controller,f.node,np,newIdentity.Recipient(),newACK,genesisTime);err==nil{t.Fatal("lost pin silently recreated")}
  if err=os.Rename(pinPath+".lost",pinPath);err!=nil{t.Fatal(err)}
  if err=os.WriteFile(marker,[]byte("corrupt"),0600);err!=nil{t.Fatal(err)}
  if _,err=NodeSuccessorReadiness(nd,ready,f.controller,f.node,nk,check,genesisTime);err==nil||checks!=1{t.Fatal("corrupt activation opened readiness")}
  if _,err=ActivateNodeSuccessor(nd,fresh,f.controller,f.node,nk,genesisTime);err==nil{t.Fatal("corrupt activation overwritten")}
  if err=os.WriteFile(marker,prior,0600);err!=nil{t.Fatal(err)}
  // Losing the two older files must not re-open the old authority, nor
  // permit a stale rewrite of the trust ceremony while newer markers exist.
  fencePath:=filepath.Join(nd,NodeFenceName)
  prepareFile:=filepath.Join(nd,NodeSuccessorPrepareName)
  if err=os.Rename(fencePath,fencePath+".lost");err!=nil{t.Fatal(err)}
  if err=os.Rename(prepareFile,prepareFile+".lost");err!=nil{t.Fatal(err)}
  if RequireNodeUnfenced(nd)==nil{t.Fatal("loss of earlier markers reopened old authority")}
  if _,err=FenceNode(nd,request,f.controller,f.node,nk,genesisTime);err==nil{t.Fatal("missing old fence recreated")}
  if err=os.Rename(fencePath+".lost",fencePath);err!=nil{t.Fatal(err)}
  if _,err=PrepareNodeSuccessor(nd,p1,f.controller,f.node,nk,genesisTime);err==nil{t.Fatal("missing preparation recreated")}
  if err=os.Rename(prepareFile+".lost",prepareFile);err!=nil{t.Fatal(err)}
  if RequireNodeUnfenced(nd)==nil{t.Fatal("activation enabled regular commands")}
 }
 bootstrapPath:=filepath.Join(candidateDir,successorBootstrapName)
 if e=os.WriteFile(bootstrapPath,[]byte("corrupt"),0600);e!=nil{t.Fatal(e)}
 if e=VerifySuccessorBootstrapACK(candidateDir,cp.Ledger,proof,f.controller,cert,newIdentity.Recipient(),newACK,digest);e==nil{t.Fatal("corrupt candidate marker verified")}
 if e=RecordSuccessorBootstrapACK(candidateDir,cp.Ledger,proof,f.controller,cert,sk,newIdentity.Recipient(),newACK,digest,genesisACK);e==nil{t.Fatal("corrupt candidate marker overwritten")}
 genesisPath:=filepath.Join(replicaDir,successorGenesisName)
 st,e:=os.Stat(genesisPath);if e!=nil||st.Mode().Perm()!=0600{t.Fatal("genesis record not private",e)}
 if e=os.WriteFile(genesisPath,[]byte("corrupt"),0600);e!=nil{t.Fatal(e)}
 if _,_,e=ReadSuccessorGenesis(replicaDir,proof,f.controller,cert,newIdentity,newACK);e==nil{t.Fatal("corrupt genesis recovered")}
 if _,e=AcceptSuccessorGenesis(replicaDir,wire,proof,f.controller,cert,newIdentity,newACKKey,genesisTime);e==nil{t.Fatal("corrupt genesis overwritten")}
 if got,e:=os.ReadFile(genesisPath);e!=nil||string(got)!="corrupt"{t.Fatal("corrupt state changed",e)}
 if e=RequireNodeUnfenced(nd);e==nil{t.Fatal("genesis enabled regular agent")}
 // Losing one marker must never enable old authority or reinitialize intake.
 if e=os.Remove(filepath.Join(rd,NodeFenceName));e!=nil{t.Fatal(e)}
 if e=RequireNodeUnfenced(rd);e==nil{t.Fatal("missing fence reopened old node")}
 if _,e=FenceNode(rd,rr,f.controller,retired.ID,rk,now);e==nil{t.Fatal("lost prior fence silently recreated")}
 if _,e=PrepareNodeSuccessor(rd,p2,f.controller,retired.ID,rk,now);e==nil{t.Fatal("preparation trusted missing fence")}
 durablePrepare,e:=os.ReadFile(preparePath);if e!=nil{t.Fatal(e)}
 if e=os.WriteFile(preparePath,[]byte("corrupt"),0600);e!=nil{t.Fatal(e)}
 if _,_,_,e=ReadPreparedStandbySuccessor(storeDir,f.controller,f.identity,f.standby);e==nil{t.Fatal("corrupt standby preparation restored")}
 if _,e=PrepareStandbySuccessor(storeDir,f.controller,f.identity,ack,intent,ev,now);e==nil{t.Fatal("corrupt standby preparation overwritten")}
 if e=os.WriteFile(preparePath,durablePrepare,0600);e!=nil{t.Fatal(e)}
 if e=os.Remove(filepath.Join(storeDir,standbyHandoverSealName));e!=nil{t.Fatal(e)}
 if e=InitStandbyStore(storeDir,f.controller,f.identity,f.standby);e==nil{t.Fatal("lost seal reopened standby intake")}
 if _,e=SealStandbyHandover(storeDir,f.controller,f.identity,ack,proof.Proposal);e==nil{t.Fatal("lost terminal seal recreated after preparation")}
 if _,e=PrepareStandbySuccessor(storeDir,f.controller,f.identity,ack,intent,ev,now);e==nil{t.Fatal("certificate returned from incomplete terminal store")}
 // The retained account evidence is unchanged by either preparation.
 if a.AvailableGB()!=3||a.Token!=f.ledger.Account(f.account).Token||a.Period!=f.ledger.Account(f.account).Period{t.Fatal("preparation mutated escrow or identity")}
 if e=os.WriteFile(marker,[]byte("corrupt"),0600);e!=nil{t.Fatal(e)}
 if e=RequireNodeUnfenced(nd);e==nil{t.Fatal("corrupt marker disabled fence")}
 if _,e=FenceNode(nd,fresh,f.controller,f.node,nk,now.Add(time.Second));e==nil{t.Fatal("corrupt marker overwritten")}
 if got,e:=os.ReadFile(marker);e!=nil||string(got)!="corrupt"{t.Fatal("corrupt marker mutated",e)}
}
