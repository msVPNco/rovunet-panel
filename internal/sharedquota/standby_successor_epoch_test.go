//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "testing"
 "time"

 "filippo.io/age"
)

func epochFixtureLedger(t *testing.T,l *Ledger)*Ledger{
 t.Helper()
 raw,x:=json.Marshal(l);if x!=nil{t.Fatal(x)}
 var next Ledger
 if x=json.Unmarshal(raw,&next);x!=nil{t.Fatal(x)}
 return &next
}
func exerciseSuccessorEpochJournal(t *testing.T,l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,successor ed25519.PrivateKey,identity *age.X25519Identity,ackKey ed25519.PrivateKey,genesisWire []byte,genesisDigest string,genesisACK []byte,store string,peer *StandbySSHPeer,now time.Time,makeDir func()string){
 t.Helper()
 ack:=ackKey.Public().(ed25519.PublicKey)
 epoch,x:=NewSuccessorEpoch(proof,old,cert,identity.Recipient(),ack,genesisDigest,genesisACK);if x!=nil{t.Fatal(x)}
 if _,x=NewSuccessorEpoch(proof,old,cert,identity.Recipient(),ack,genesisDigest,[]byte("bad ACK"));x==nil{t.Fatal("unacknowledged epoch constructed")}
 cp,receipt,x:=ReadSuccessorEpochHead(store,proof,old,cert,identity,ack)
 if x!=nil||cp.Digest!=genesisDigest||!bytes.Equal(receipt,genesisACK){t.Fatal("epoch not anchored to durable genesis",x)}
 next:=epochFixtureLedger(t,l)
 account,x:=next.Create("epoch-account",5,now.Add(time.Hour));if x!=nil{t.Fatal(x)}
 node:=""
 for _,n:=range next.Nodes{if !n.Retired{node=n.ID;break}}
 if _,x=next.Allocate(account,node,2,now);x!=nil{t.Fatal(x)}
 original:=l.Accounts[0]
 if x=next.Release(original.ID,original.Grants[0].Grant.ID);x!=nil{t.Fatal(x)}
 seq:=cp.Sequence+1
 if _,_,_,x=epoch.SealCheckpoint(next,ackKey,seq,genesisDigest);x==nil{t.Fatal("ACK key became epoch writer")}
 altered:=epochFixtureLedger(t,next);altered.Controller=BindingID(successor.Public().(ed25519.PublicKey))
 if _,_,_,x=epoch.SealCheckpoint(altered,successor,seq,genesisDigest);x==nil{t.Fatal("logical controller changed")}
 altered=epochFixtureLedger(t,next)
 altered.Nodes[0].PublicKey=append([]byte(nil),ack...)
 if _,_,_,x=epoch.SealCheckpoint(altered,successor,seq,genesisDigest);x==nil{t.Fatal("uncertified node accepted")}
 wire,digest,sha,x:=epoch.SealCheckpoint(next,successor,seq,genesisDigest);if x!=nil{t.Fatal(x)}
 if _,x=AcceptSuccessorEpochCheckpoint(makeDir(),wire,proof,old,cert,identity,ackKey,seq,genesisDigest);x==nil{t.Fatal("checkpoint initialized missing genesis")}
 if _,x=AcceptSuccessorEpochCheckpoint(store,wire,proof,old,cert,identity,ackKey,seq+1,genesisDigest);x==nil{t.Fatal("gapped epoch checkpoint accepted")}
 if _,x=AcceptSuccessorEpochCheckpoint(store,genesisWire,proof,old,cert,identity,ackKey,seq,genesisDigest);x==nil{t.Fatal("genesis ciphertext treated as mutation")}
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 deliver:=func(c context.Context,s uint64,p,d,hash string,w []byte)([]byte,error){
  if peer!=nil{return epoch.SendCheckpoint(c,*peer,s,p,d,hash,w)}
  return AcceptSuccessorEpochCheckpoint(store,w,proof,old,cert,identity,ackKey,s,p)
 }
 bootstrap,journalDir:=makeDir(),makeDir()
 j:=SuccessorEpochJournal{Epoch:epoch,Signer:successor,Deliver:deliver}
 if x=j.Init(journalDir,bootstrap,l);x==nil{t.Fatal("journal initialized without candidate bootstrap marker")}
 if x=RecordSuccessorBootstrapACK(bootstrap,l,proof,old,cert,successor,identity.Recipient(),ack,genesisDigest,genesisACK);x!=nil{t.Fatal(x)}
 if x=j.Init(journalDir,bootstrap,next);x==nil{t.Fatal("journal initialized with nonterminal ledger")}
 if x=j.Init(journalDir,bootstrap,l);x!=nil{t.Fatal(x)}
 if x=j.Init(journalDir,bootstrap,l);x!=nil{t.Fatal("genesis init retry failed",x)}
 if local,x:=j.ReadCommitted(journalDir);x!=nil||local.Digest!=genesisDigest{t.Fatal("invalid journal genesis",x)}
 var stagedWire []byte
 j.Deliver=func(c context.Context,s uint64,p,d,hash string,w []byte)([]byte,error){
  if s!=seq||p!=genesisDigest||d!=digest||hash!=sha{t.Fatal("journal staged unexpected candidate")}
  stagedWire=append([]byte(nil),w...)
  if _,x:=deliver(c,s,p,d,hash,w);x!=nil{return nil,x}
  return nil,errors.New("fixture remote ACK lost before local head publication")
 }
 if x=j.Commit(ctx,journalDir,l,next);x==nil||len(stagedWire)==0{t.Fatal("lost ACK reported mutation committed")}
 if _,x=j.ReadCommitted(journalDir);x==nil{t.Fatal("pending journal exposed committed view")}
 if x=j.Commit(ctx,journalDir,l,next);x==nil{t.Fatal("pending mutation replaced")}
 remote,remoteACK,x:=ReadSuccessorEpochHead(store,proof,old,cert,identity,ack)
 if x!=nil||remote.Digest!=digest||remote.Ledger.Account(account).AvailableGB()!=3||remote.Ledger.Account(original.ID).AvailableGB()!=original.AvailableGB(){t.Fatal("remote lost quota or escrow",x)}
 if x=epoch.VerifyACK(remoteACK,seq,genesisDigest,digest,sha);x!=nil{t.Fatal(x)}
 if x=epoch.VerifyACK(remoteACK,seq,genesisDigest,digest,epoch.certificate.LedgerSHA);x==nil{t.Fatal("ACK accepted for different ledger")}
 if _,x=AcceptSuccessorGenesis(store,genesisWire,proof,old,cert,identity,ackKey,now);x==nil{t.Fatal("old genesis restored after highwater advanced")}
 j.Deliver=func(c context.Context,s uint64,p,d,hash string,w []byte)([]byte,error){
  if !bytes.Equal(stagedWire,w){t.Fatal("recovery replaced pending ciphertext")}
  return deliver(c,s,p,d,hash,w)
 }
 if x=j.Recover(ctx,journalDir);x!=nil{t.Fatal("pending recovery failed",x)}
 local,x:=j.ReadCommitted(journalDir)
 if x!=nil||local.Digest!=digest||local.Ledger.Controller!=l.Controller||local.Ledger.Account(original.ID).Token!=original.Token||local.Ledger.Account(original.ID).Period!=original.Period||local.Ledger.Account(account).AvailableGB()!=3{t.Fatal("local recovery changed identity or quota",x)}
 if x=j.Init(journalDir,bootstrap,l);x==nil{t.Fatal("advanced journal reset")}
 if x=j.Commit(ctx,journalDir,l,next);x==nil{t.Fatal("stale plan committed")}
 fork:=epochFixtureLedger(t,next)
 if _,x=fork.Create("fork",1,now.Add(time.Hour));x!=nil{t.Fatal(x)}
 fw,fd,fh,x:=epoch.SealCheckpoint(fork,successor,seq,genesisDigest);if x!=nil{t.Fatal(x)}
 if _,x=deliver(ctx,seq,genesisDigest,fd,fh,fw);x==nil{t.Fatal("same sequence fork accepted")}
 changed:=epochFixtureLedger(t,next)
 changed.Account(original.ID).Token=ID();changed.Account(original.ID).Revision++
 cw,cd,ch,x:=epoch.SealCheckpoint(changed,successor,seq+1,digest);if x!=nil{t.Fatal(x)}
 if _,x=deliver(ctx,seq+1,digest,cd,ch,cw);x==nil{t.Fatal("existing account token silently replaced")}
 dropped:=epochFixtureLedger(t,next)
 dropped.Account(original.ID).Grants=nil;dropped.Account(original.ID).Revision++
 dw,dd,dh,x:=epoch.SealCheckpoint(dropped,successor,seq+1,digest);if x!=nil{t.Fatal(x)}
 if _,x=deliver(ctx,seq+1,digest,dd,dh,dw);x==nil{t.Fatal("unclosed reservation silently dropped")}
 j.Deliver=deliver
 if x=next.RecordHealth(node,true,now);x!=nil{t.Fatal(x)}
 if x=j.Commit(ctx,journalDir,local.Ledger,next);x!=nil{t.Fatal("second epoch mutation failed",x)}
 latest,x:=j.ReadCommitted(journalDir);if x!=nil{t.Fatal(x)}
 remote,remoteACK,x=ReadSuccessorEpochHead(store,proof,old,cert,identity,ack)
 if x!=nil||remote.Sequence!=seq+1||latest.Digest!=remote.Digest||latest.Ledger.Account(original.ID).Token!=original.Token{t.Fatal("second epoch head mismatch",x)}
 // Even a legitimately signed successor command cannot change its grant
 // or action beyond the independent ACK permit root. Neither other
 // account data nor the whole ledger is sent to the node.
 acct:=latest.Ledger.Account(account)
 grant:=&acct.Grants[0]
 permit,ok:=permittedGrant(latest.Ledger,acct,grant);if !ok{t.Fatal("fixture permit unavailable")}
 root,path,found:=permitTree(latest.Ledger,&permit)
 if !found||len(path)==0||!verifyPermit(root,permit,path){t.Fatal("multi-grant permit path invalid")}
 q,x:=latest.Ledger.Request(account,grant.Grant.ID,now);if x!=nil{t.Fatal(x)}
 p:=nodeEpochGrant{Purpose:nodeEpochGrantPurpose,Binding:epoch.binding,Request:q,ACK:remoteACK,Proof:path,NotAfter:permit.NotAfter}
 signed:=func(p nodeEpochGrant)[]byte{t.Helper();raw,x:=Sign(p,successor);if x!=nil{t.Fatal(x)};return append([]byte(nodeEpochGrantMagic),raw...)}
 if _,_,x=epoch.verifyEpochGrant(signed(p),node,now);x!=nil{t.Fatal("actual independently acknowledged permit rejected",x)}
 for _,change:=range []func(*nodeEpochGrant){
  func(p *nodeEpochGrant){p.Request.Grant.GB++},
  func(p *nodeEpochGrant){p.Request.Grant.Account=ID()},
  func(p *nodeEpochGrant){p.Request.Action="close";p.NotAfter=0},
  func(p *nodeEpochGrant){p.NotAfter++},
  func(p *nodeEpochGrant){p.Proof=nil},
 }{
  bad:=p;change(&bad)
  if _,_,x=epoch.verifyEpochGrant(signed(bad),node,now);x==nil{t.Fatal("successor signature bypassed independent grant commitment")}
 }
 // A fresh nonce cannot extend the acknowledged readiness window.
 stale:=p;stale.Request.Issued=now.Add(6*time.Minute).Unix()
 if _,_,x=epoch.verifyEpochGrant(signed(stale),node,now.Add(6*time.Minute));x==nil{t.Fatal("expired permit authorized a fresh command")}
 if _,x=j.AuthorizeNodeRequest(journalDir,q,now);x==nil{t.Fatal("unactivated staging journal authorized command")}

 if _,x=deliver(ctx,seq,genesisDigest,digest,sha,wire);x==nil{t.Fatal("older signed epoch checkpoint replay accepted")}
 if _,_,x=ReadSuccessorGenesis(store,proof,old,cert,identity,ack);x==nil{t.Fatal("advanced epoch read returned obsolete genesis")}
 if x=os.WriteFile(filepath.Join(journalDir,successorJournalHeadName),[]byte("corrupt"),0600);x!=nil{t.Fatal(x)}
 if x=j.Recover(ctx,journalDir);x==nil{t.Fatal("corrupt journal recovered")}
 if x=j.Init(journalDir,bootstrap,l);x==nil{t.Fatal("corrupt journal reinitialized")}
}
