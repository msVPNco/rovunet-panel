package config

import (
 "errors"
 "os"
 "testing"
)
func TestSharedQuotaFrontWriterLeaseAndSnapshot(t *testing.T){
 cfg,front,_,oldFront,newFront:=sharedFrontTransactionFixture(t);path:=cfg.Path()
 stale,e:=LoadFrom(path);if e!=nil{t.Fatal(e)}
 release,e:=cfg.BeginSharedFrontWriter();if e!=nil{t.Fatal(e)}
 if another,e:=LockSharedFrontOperation(path);!errors.Is(e,ErrSharedFrontBusy){if another!=nil{another()};t.Fatal("overlapping operation accepted",e)}
 // The service pre-start hook must be able to acquire the config lock.
 if e=cfg.WithCurrentFile(func()error{return nil});e!=nil{t.Fatal(e)}
 cfg.PublicAddress="192.0.2.1"
 if e=cfg.Save();e!=nil{t.Fatal(e)}
 release()
 if another,e:=stale.BeginSharedFrontWriter();!errors.Is(e,ErrConcurrentChange){if another!=nil{another()};t.Fatal("stale config accepted",e)}
 release,e=LockSharedFrontOperation(path);if e!=nil{t.Fatal(e)}
 if e=PrepareSharedFrontPublication(cfg,front,"naive",oldFront,newFront);e!=nil{release();t.Fatal(e)}
 release()
 if another,e:=cfg.BeginSharedFrontWriter();!errors.Is(e,ErrSharedFrontPending){if another!=nil{another()};t.Fatal("pending journal accepted by normal writer",e)}
 // Recovery may reacquire the operation lease after a process died.
 release,e=LockSharedFrontOperation(path);if e!=nil{t.Fatal(e)}
 if e=ApplySharedFrontPublication(path,front,"naive",false);e!=nil{release();t.Fatal(e)}
 if e=FinishSharedFrontPublication(path,front,"naive",false);e!=nil{release();t.Fatal(e)}
 release()
 release,e=cfg.BeginSharedFrontWriter();if e!=nil{t.Fatal(e)};release()
 lock:=path+".shared-front.operation.lock"
 if e=os.Chmod(lock,0644);e!=nil{t.Fatal(e)}
 if another,e:=LockSharedFrontOperation(path);e==nil{another();t.Fatal("unsafe operation lock accepted")}
}
