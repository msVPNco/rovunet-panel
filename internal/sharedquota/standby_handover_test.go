//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "errors"
 "os"
 "path/filepath"
 "testing"
)

func TestStandbyHandoverExactTerminalSeal(t *testing.T){
 f:=makeStandbyTransportFixture(t,filepath.Join(t.TempDir(),"receiver"))
 ctx:=context.Background();dir:=primaryFixtureDir(t,f.ledger);store:=filepath.Join(f.dir,"store")
 deliver:=primaryFixtureDelivery(f)
 var lastWire []byte;var lastSeq uint64;var lastPrev string
 p:=PrimaryReplica{Controller:f.key,Recipient:f.identity.Recipient(),Standby:f.standby,Deliver:func(c context.Context,seq uint64,prev,digest string,wire []byte)([]byte,error){
  lastWire=append([]byte(nil),wire...);lastSeq=seq;lastPrev=prev
  return deliver(c,seq,prev,digest,wire)
 }}
 successor,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 another,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 if e=p.Init(dir);e!=nil{t.Fatal(e)}
 if e=p.Commit(ctx,dir,f.ledger,f.ledger);e!=nil{t.Fatal(e)}
 if _,e=p.Handover(ctx,dir,successor);e==nil{t.Fatal("unfrozen primary prepared handover")}
 if e=p.Freeze(ctx,dir);e!=nil{t.Fatal(e)}
 if _,e=p.Handover(ctx,dir,f.controller);e==nil{t.Fatal("old signer accepted as successor")}
 if _,e=p.Handover(ctx,dir,f.standby);e==nil{t.Fatal("ACK signer accepted as successor")}
 if _,e=p.Handover(ctx,dir,f.other);e==nil{t.Fatal("node signer accepted as successor")}
 var sent []byte
 p.DeliverHandover=func(_ context.Context,proposal []byte)([]byte,error){
  sent=append([]byte(nil),proposal...)
  // Wrong exact position or signature and malformed framing must not seal.
  var b handoverProposalBody
  if e:=handoverVerify(proposal,f.controller,&b);e!=nil{t.Fatal(e)}
  stale:=b;stale.Sequence++
  bad,e:=handoverSign(stale,f.key);if e!=nil{t.Fatal(e)}
  frame,e:=standbyHandoverFrame(bad);if e!=nil{t.Fatal(e)}
  var out bytes.Buffer
  if e=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(frame),&out);e==nil||out.Len()!=0{t.Fatal("stale signed proposal sealed")}
  forged:=append([]byte(nil),proposal...);forged[len(forged)-1]^=1
  frame,e=standbyHandoverFrame(forged);if e!=nil{t.Fatal(e)}
  if e=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(frame),&out);e==nil||out.Len()!=0{t.Fatal("tampered proposal sealed")}
  frame,e=standbyHandoverFrame(proposal);if e!=nil{t.Fatal(e)}
  if e=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(append(append([]byte(nil),frame...),1)),&out);e==nil||out.Len()!=0{t.Fatal("extra trailing bytes accepted")}
  if _,e=os.Lstat(filepath.Join(store,standbyHandoverSealName));!os.IsNotExist(e){t.Fatal("rejected proposal changed store")}
  if e=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(frame),fixtureLostStandbyACK{});e==nil{t.Fatal("lost response reported success")}
  return nil,errors.New("fixture response lost")
 }
 if _,e=p.Handover(ctx,dir,successor);e==nil{t.Fatal("unacknowledged terminal seal reported success")}
 pos,e:=p.Position(dir);if e!=nil||!pos.Frozen||!pos.HandoverPrepared||pos.HandoverSealed{t.Fatal("pending local proof state",e)}
 if _,e=os.Stat(filepath.Join(store,standbyHandoverSealName));e!=nil{t.Fatal("durable receiver seal lost",e)}
 p.DeliverHandover=func(_ context.Context,proposal []byte)([]byte,error){
  if !bytes.Equal(sent,proposal){t.Fatal("retained proposal was regenerated")}
  frame,e:=standbyHandoverFrame(proposal);if e!=nil{return nil,e}
  var out bytes.Buffer
  if e=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(frame),&out);e!=nil{return nil,e}
  return out.Bytes(),nil
 }
 if _,e=p.Handover(ctx,dir,another);e==nil{t.Fatal("different successor overtook retained proposal")}
 // Even a freshly signed conflicting successor cannot replace the remote seal.
 var b handoverProposalBody
 if e=handoverVerify(sent,f.controller,&b);e!=nil{t.Fatal(e)}
 b.Successor=another
 conflicting,e:=handoverSign(b,f.key);if e!=nil{t.Fatal(e)}
 cf,e:=standbyHandoverFrame(conflicting);if e!=nil{t.Fatal(e)}
 var out bytes.Buffer
 if e=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(cf),&out);e==nil||out.Len()!=0{t.Fatal("remote successor overwritten")}
 seal,e:=p.Handover(ctx,dir,successor);if e!=nil{t.Fatal(e)}
 pos,e=p.Position(dir);if e!=nil||!pos.HandoverPrepared||!pos.HandoverSealed{t.Fatal("handover seal not verified",e)}
 p.DeliverHandover=func(context.Context,[]byte)([]byte,error){t.Fatal("committed seal retried network");return nil,nil}
 if exact,e:=p.Handover(ctx,dir,successor);e!=nil||!bytes.Equal(exact,seal){t.Fatal("local exact retry mismatch",e)}
 cp,_,e:=ReadStandbyStore(store,f.controller,f.identity,f.standby);if e!=nil||cp.Sequence!=pos.Sequence||cp.Digest!=pos.Digest||cp.Ledger.Account(f.account).AvailableGB()!=3||cp.Ledger.Account(f.account).Token!=f.ledger.Account(f.account).Token{t.Fatal("handover lost quota, identity or checkpoint",e)}
 header,e:=standbyHeader(lastSeq,lastPrev,len(lastWire));if e!=nil{t.Fatal(e)}
 if e=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(append(header,lastWire...)),&out);e==nil{t.Fatal("terminal receiver returned an old ACK")}
 next,_,e:=SealStandbyCheckpoint(cp.Ledger,f.key,f.identity.Recipient(),cp.Sequence+1,cp.Digest);if e!=nil{t.Fatal(e)}
 header,e=standbyHeader(cp.Sequence+1,cp.Digest,len(next));if e!=nil{t.Fatal(e)}
 if e=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(append(header,next...)),&out);e==nil{t.Fatal("terminal receiver accepted new write")}
 if e=InitStandbyStore(store,f.controller,f.identity,f.standby);e==nil{t.Fatal("terminal receiver reinitialized")}
 if e=os.Remove(filepath.Join(dir,PrimaryStandbyFreezeName));e!=nil{t.Fatal(e)}
 if e=p.Commit(ctx,dir,cp.Ledger,cp.Ledger);e==nil{t.Fatal("missing freeze bypassed retained terminal markers")}
 if _,e=p.Position(dir);e==nil{t.Fatal("missing freeze reported valid handover")}
}
