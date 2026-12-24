//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "os"
 "path/filepath"
 "testing"
 "time"
)

func TestStandbyNodeFenceEveryNodeAndExactProof(t *testing.T){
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
