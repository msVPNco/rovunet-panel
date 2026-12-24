//go:build linux

package sharedquota

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "testing"
)

func TestPrimaryStandbyPlannedFreeze(t *testing.T){
 f:=makeStandbyTransportFixture(t,filepath.Join(t.TempDir(),"receiver"))
 ctx:=context.Background();dir:=primaryFixtureDir(t,f.ledger)
 deliver:=primaryFixtureDelivery(f)
 p:=PrimaryReplica{Controller:f.key,Recipient:f.identity.Recipient(),Standby:f.standby,Deliver:deliver}
 if e:=p.Init(dir);e!=nil{t.Fatal(e)}
 if e:=p.Commit(ctx,dir,f.ledger,f.ledger);e!=nil{t.Fatal(e)}
 pos,e:=p.Position(dir);if e!=nil||pos.Sequence!=1||pos.Frozen{t.Fatal("initial position",e)}
 p.Deliver=func(context.Context,uint64,string,string,[]byte)([]byte,error){return nil,errors.New("fixture disconnected")}
 if e=p.Freeze(ctx,dir);e==nil{t.Fatal("freeze succeeded without final ACK")}
 if _,e=os.Lstat(filepath.Join(dir,PrimaryStandbyFreezeName));!os.IsNotExist(e){t.Fatal("failed freeze installed stop marker")}
 if _,e=p.Position(dir);e==nil{t.Fatal("pending final checkpoint advertised as committed")}
 p.Deliver=deliver
 if e=p.Recover(ctx,dir);e!=nil{t.Fatal(e)}
 if e=p.Freeze(ctx,dir);e!=nil{t.Fatal(e)}
 pos,e=p.Position(dir);if e!=nil||!pos.Frozen||pos.Sequence!=3{t.Fatal("freeze position",e)}
 remote,_,e:=ReadStandbyStore(filepath.Join(f.dir,"store"),f.controller,f.identity,f.standby)
 if e!=nil||remote.Sequence!=pos.Sequence||remote.Digest!=pos.Digest||remote.Ledger.Account(f.account).AvailableGB()!=3{t.Fatal("final replica was not exact",e)}
 p.Deliver=func(context.Context,uint64,string,string,[]byte)([]byte,error){t.Fatal("frozen retry used transport");return nil,nil}
 if e=p.Freeze(ctx,dir);e!=nil{t.Fatal("freeze retry",e)}
 if e=p.Commit(ctx,dir,f.ledger,f.ledger);e==nil{t.Fatal("frozen primary mutated")}
 if e=p.Init(dir);e==nil{t.Fatal("frozen primary reinitialized")}
 if e=p.Recover(ctx,dir);e==nil{t.Fatal("frozen primary recovered as live")}
 if _,e=p.ReadCommitted(dir);e==nil{t.Fatal("frozen primary published")}
 // A tampered marker fails closed, not a way to resume or change roles.
 if e=os.WriteFile(filepath.Join(dir,PrimaryStandbyFreezeName),[]byte("corrupt"),0600);e!=nil{t.Fatal(e)}
 if _,e=p.Position(dir);e==nil{t.Fatal("corrupt freeze accepted")}
 if e=p.Commit(ctx,dir,f.ledger,f.ledger);e==nil{t.Fatal("corrupt freeze allowed mutation")}
}
