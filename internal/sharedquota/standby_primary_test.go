//go:build linux

package sharedquota

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func primaryFixtureCopy(t *testing.T,l *Ledger)*Ledger{
	t.Helper()
	raw,err:=json.Marshal(l)
	if err!=nil{t.Fatal(err)}
	var copy Ledger
	if err=Strict(raw,&copy);err!=nil{t.Fatal(err)}
	return &copy
}

func primaryFixtureDir(t *testing.T,l *Ledger)string{
	t.Helper()
	dir:=filepath.Join(t.TempDir(),"primary")
	if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
	if err:=os.Mkdir(filepath.Join(dir,PrimaryStandbyDirectoryName),0700);err!=nil{t.Fatal(err)}
	raw,err:=json.Marshal(l)
	if err!=nil{t.Fatal(err)}
	if err=os.WriteFile(filepath.Join(dir,"ledger.json"),raw,0600);err!=nil{t.Fatal(err)}
	return dir
}

func primaryFixtureLedger(t *testing.T,dir string)*Ledger{
	t.Helper()
	raw,err:=os.ReadFile(filepath.Join(dir,"ledger.json"))
	if err!=nil{t.Fatal(err)}
	var l Ledger
	if !standbyCanonical(raw,&l)||l.Validate()!=nil{t.Fatal("invalid primary fixture ledger")}
	return &l
}

func primaryFixtureDelivery(f standbyTransportFixture) StandbyDelivery {
	return func(_ context.Context,seq uint64,prev,digest string,wire []byte)([]byte,error){
		header,err:=standbyHeader(seq,prev,len(wire))
		if err!=nil{return nil,err}
		var out bytes.Buffer
		if err=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(append(header,wire...)),&out);err!=nil{return nil,err}
		return append([]byte(nil),out.Bytes()...),nil
	}
}

func TestPrimaryStandbyDurableMutationAndRecovery(t *testing.T){
	f:=makeStandbyTransportFixture(t,filepath.Join(t.TempDir(),"receiver"))
	ctx:=context.Background()
	dir:=primaryFixtureDir(t,f.ledger)
	deliver:=primaryFixtureDelivery(f)
	p:=PrimaryReplica{Controller:f.key,Recipient:f.identity.Recipient(),Standby:f.standby}
	if err:=p.Commit(ctx,dir,f.ledger,f.ledger);err==nil{t.Fatal("uninitialized primary accepted mutation")}
	if err:=p.Init(dir);err!=nil{t.Fatal(err)}
	if err:=p.Commit(ctx,dir,f.ledger,f.ledger);err==nil{t.Fatal("unavailable replica acknowledged initial checkpoint")}
	p.Deliver=deliver
	if err:=p.Recover(ctx,dir);err!=nil{t.Fatal(err)}
	before:=primaryFixtureLedger(t,dir)
	next:=primaryFixtureCopy(t,before)
	nodePub,_,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{t.Fatal(err)}
	n:=Node{ID:ID(),Host:"192.0.2.2",Port:22,SSHKey:"/fixture/key2",KnownHosts:"/fixture/hosts2",PublicKey:nodePub}
	if err=next.AddNode(n);err!=nil{t.Fatal(err)}
	gid,err:=next.Allocate(f.account,n.ID,2,time.Now())
	if err!=nil{t.Fatal(err)}
	var sent []byte
	p.Deliver=func(c context.Context,seq uint64,prev,digest string,wire []byte)([]byte,error){
		if seq!=2{t.Fatal("unexpected checkpoint position")}
		sent=append([]byte(nil),wire...)
		if _,e:=deliver(c,seq,prev,digest,wire);e!=nil{t.Fatal(e)}
		return nil,errors.New("fixture response lost after durable remote acceptance")
	}
	if err=p.Commit(ctx,dir,before,next);err==nil{t.Fatal("lost response reported success")}
	if got:=primaryFixtureLedger(t,dir);got.Account(f.account).AvailableGB()!=3 || got.Node(n.ID)!=nil{
		t.Fatal("local mutation visible without durable ACK")
	}
	remote,_,err:=ReadStandbyStore(filepath.Join(f.dir,"store"),f.controller,f.identity,f.standby)
	if err!=nil || remote.Sequence!=2 || remote.Ledger.Account(f.account).AvailableGB()!=1{t.Fatal("remote commit was lost",err)}
	if err=p.Commit(ctx,dir,before,before);err==nil{t.Fatal("a different mutation overtook the pending reservation")}
	p.Deliver=func(c context.Context,seq uint64,prev,digest string,wire []byte)([]byte,error){
		if seq!=2 || !bytes.Equal(sent,wire){t.Fatal("retry regenerated or replaced the exact checkpoint")}
		return deliver(c,seq,prev,digest,wire)
	}
	if err=p.Recover(ctx,dir);err!=nil{t.Fatal(err)}
	got:=primaryFixtureLedger(t,dir)
	if got.Account(f.account).AvailableGB()!=1 || got.Account(f.account).Token!=before.Account(f.account).Token ||
		got.Account(f.account).Period!=before.Account(f.account).Period || got.Account(f.account).Expires!=before.Account(f.account).Expires ||
		got.Account(f.account).Allocation(gid)==nil{t.Fatal("recovery changed identity, expiry or escrow")}
	if err=p.Commit(ctx,dir,before,next);err==nil{t.Fatal("stale plan was accepted after recovery")}
	// Invalid ACK must not publish the mutation or discard the reservation.
	next=primaryFixtureCopy(t,got)
	if err=next.Release(f.account,gid);err!=nil{t.Fatal(err)}
	p.Deliver=func(context.Context,uint64,string,string,[]byte)([]byte,error){return []byte("fake ACK"),nil}
	if err=p.Commit(ctx,dir,got,next);err==nil{t.Fatal("forged ACK accepted")}
	if x:=primaryFixtureLedger(t,dir).Account(f.account);x.Allocation(gid).State!="pending" || x.AvailableGB()!=1{t.Fatal("forged ACK changed authority")}
	p.Deliver=deliver
	if err=p.Recover(ctx,dir);err!=nil{t.Fatal(err)}
	if x:=primaryFixtureLedger(t,dir).Account(f.account);x.Allocation(gid).State!="closing" || x.AvailableGB()!=1{t.Fatal("closing released escrow without final receipt")}
}

func TestPrimaryStandbyCrashBoundaries(t *testing.T){
	for _,phase:=range []string{"after-ack","after-ledger","after-head","after-ack-cleanup","unacknowledged-local"}{
		t.Run(phase,func(t *testing.T){
			f:=makeStandbyTransportFixture(t,filepath.Join(t.TempDir(),"receiver"))
			ctx:=context.Background()
			dir:=primaryFixtureDir(t,f.ledger)
			deliver:=primaryFixtureDelivery(f)
			p:=PrimaryReplica{Controller:f.key,Recipient:f.identity.Recipient(),Standby:f.standby,Deliver:deliver}
			if err:=p.Init(dir);err!=nil{t.Fatal(err)}
			if err:=p.Commit(ctx,dir,f.ledger,f.ledger);err!=nil{t.Fatal(err)}
			before:=primaryFixtureLedger(t,dir)
			next:=primaryFixtureCopy(t,before)
			if err:=next.Revoke(f.account);err!=nil{t.Fatal(err)}
			a,err:=p.open(dir)
			if err!=nil{t.Fatal(err)}
			defer func(){if a!=nil{a.close()}}()
			h,_,err:=p.readHead(a)
			if err!=nil{t.Fatal(err)}
			r,b,err:=p.stage(a,h,next)
			if err!=nil{t.Fatal(err)}
			if phase=="unacknowledged-local"{
				// An unrelated/bypassing writer must not be legitimized.
				if err=publishStandbyRaw(a.manager,"ledger.json",r.Ledger,true);err!=nil{t.Fatal(err)}
				a.close();a=nil
				p.Deliver=func(context.Context,uint64,string,string,[]byte)([]byte,error){t.Fatal("bypassed local publication caused remote effect");return nil,nil}
				if err=p.Recover(ctx,dir);err==nil{t.Fatal("unacknowledged local mutation accepted")}
				return
			}
			ack,err:=deliver(ctx,b.Sequence,b.Previous,b.Digest,r.Wire)
			if err!=nil{t.Fatal(err)}
			if err=publishStandbyRaw(a.journal,primaryACKName,ack,false);err!=nil{t.Fatal(err)}
			if phase!="after-ack"{
				if err=publishStandbyRaw(a.manager,"ledger.json",r.Ledger,true);err!=nil{t.Fatal(err)}
			}
			if phase=="after-head"||phase=="after-ack-cleanup"{
				newHead:=primaryHeadBody{Version:1,Purpose:primaryHeadPurpose,Pins:a.pins,Sequence:b.Sequence,Previous:b.Previous,Digest:b.Digest,LedgerSHA:b.After}
				if err=p.writeHead(a,newHead,ack,true);err!=nil{t.Fatal(err)}
			}
			if phase=="after-ack-cleanup"{
				if err=unix.Unlinkat(int(a.journal.Fd()),primaryACKName,0);err!=nil{t.Fatal(err)}
				if err=a.journal.Sync();err!=nil{t.Fatal(err)}
			}
			a.close();a=nil
			p.Deliver=nil // Recovery after a stored ACK needs no connectivity.
			if err=p.Recover(ctx,dir);err!=nil{t.Fatal(err)}
			if x:=primaryFixtureLedger(t,dir).Account(f.account);!x.Revoked || x.AvailableGB()!=3{t.Fatal("forward recovery changed reservation")}
			a,err=p.open(dir)
			if err!=nil{t.Fatal(err)}
			h,_,err=p.readHead(a)
			if err!=nil||h.Sequence!=2||h.LedgerSHA!=a.localSHA{t.Fatal("recovered highwater mismatch",err)}
			if r,_,err=p.readPending(a);err!=nil||r!=nil{t.Fatal("recovery failed to clean transaction",err)}
			if raw,err:=primaryReadACK(a);err!=nil||raw!=nil{t.Fatal("recovery failed to clean auxiliary ACK",err)}
		})
	}
}

func TestPrimaryStandbyRejectsCorruptAndMissingJournal(t *testing.T){
	f:=makeStandbyTransportFixture(t,filepath.Join(t.TempDir(),"receiver"))
	dir:=primaryFixtureDir(t,f.ledger)
	ctx:=context.Background()
	p:=PrimaryReplica{Controller:f.key,Recipient:f.identity.Recipient(),Standby:f.standby,Deliver:primaryFixtureDelivery(f)}
	if err:=p.Init(dir);err!=nil{t.Fatal(err)}
	if err:=p.Commit(ctx,dir,f.ledger,f.ledger);err!=nil{t.Fatal(err)}
	before:=primaryFixtureLedger(t,dir)
	next:=primaryFixtureCopy(t,before)
	if err:=next.Revoke(f.account);err!=nil{t.Fatal(err)}
	p.Deliver=nil
	if err:=p.Commit(ctx,dir,before,next);err==nil{t.Fatal("offline mutation accepted")}
	journal:=filepath.Join(dir,PrimaryStandbyDirectoryName)
	path:=filepath.Join(journal,primaryPendingName)
	raw,err:=os.ReadFile(path)
	if err!=nil{t.Fatal(err)}
	tamper:=append([]byte(nil),raw...)
	tamper[len(tamper)-1]^=1
	if err=os.WriteFile(path,tamper,0600);err!=nil{t.Fatal(err)}
	p.Deliver=func(context.Context,uint64,string,string,[]byte)([]byte,error){t.Fatal("corrupt transaction caused delivery");return nil,nil}
	if err=p.Recover(ctx,dir);err==nil{t.Fatal("corrupt transaction recovered")}
	if err=p.Init(dir);err==nil{t.Fatal("corrupt transaction reset")}
	if err=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
	if err=os.Rename(filepath.Join(journal,primaryHeadName),filepath.Join(journal,"head.old"));err!=nil{t.Fatal(err)}
	if err=p.Recover(ctx,dir);err==nil{t.Fatal("missing highwater recovered")}
	if err=p.Init(dir);err==nil{t.Fatal("missing highwater reset")}
	if primaryFixtureLedger(t,dir).Account(f.account).Revoked{t.Fatal("corrupt journal changed local ledger")}
}
