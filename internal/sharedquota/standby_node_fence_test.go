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
 if e=os.WriteFile(marker,[]byte("corrupt"),0600);e!=nil{t.Fatal(e)}
 if e=RequireNodeUnfenced(nd);e==nil{t.Fatal("corrupt marker disabled fence")}
 if _,e=FenceNode(nd,fresh,f.controller,f.node,nk,now.Add(time.Second));e==nil{t.Fatal("corrupt marker overwritten")}
 if got,e:=os.ReadFile(marker);e!=nil||string(got)!="corrupt"{t.Fatal("corrupt marker mutated",e)}
}
