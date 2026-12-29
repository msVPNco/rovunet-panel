package config

import (
 "errors"
 "os"
 "testing"
)
func TestSharedQuotaFrontMaintenanceLease(t *testing.T){
 cfg,front,_,oldFront,newFront:=sharedFrontTransactionFixture(t);path:=cfg.Path()
 first,e:=LockSharedFrontMaintenance(path,false);if e!=nil{t.Fatal(e)}
 // A child post-update can take a second shared lease; ordinary Caddy
 // creation uses the separate operation lease.
 child,e:=LockSharedFrontMaintenance(path,false);if e!=nil{first();t.Fatal(e)}
 writer,e:=cfg.BeginSharedFrontWriter();if e!=nil{child();first();t.Fatal(e)};writer()
 if other,e:=LockSharedFrontMaintenance(path,true);!errors.Is(e,ErrSharedFrontBusy){if other!=nil{other()};t.Fatal("exclusive lease overlapped admin action",e)}
 first()
 if other,e:=LockSharedFrontMaintenance(path,true);!errors.Is(e,ErrSharedFrontBusy){if other!=nil{other()};t.Fatal("exclusive lease overlapped child",e)}
 child()
 exclusive,e:=LockSharedFrontMaintenance(path,true);if e!=nil{t.Fatal(e)}
 op,e:=LockSharedFrontOperation(path);if e!=nil{exclusive();t.Fatal(e)}
 // The pre-start hook's filesystem publication remains possible.
 if e=cfg.WithCurrentFile(func()error{return nil});e!=nil{t.Fatal(e)}
 if ordinary,e:=LockSharedFrontMaintenance(path,false);!errors.Is(e,ErrSharedFrontBusy){if ordinary!=nil{ordinary()};t.Fatal("admin action overlapped activation",e)}
 if e=PrepareSharedFrontPublication(cfg,front,"naive",oldFront,newFront);e!=nil{t.Fatal(e)}
 op();exclusive()
 if ordinary,e:=LockSharedFrontMaintenance(path,false);!errors.Is(e,ErrSharedFrontPending){if ordinary!=nil{ordinary()};t.Fatal("pending journal did not fence admin",e)}
 // An interrupted process releases leases, but only recovery can acquire
 // the exclusive maintenance lease and clear the pending journal.
 exclusive,e=LockSharedFrontMaintenance(path,true);if e!=nil{t.Fatal(e)}
 op,e=LockSharedFrontOperation(path);if e!=nil{exclusive();t.Fatal(e)}
 if e=ApplySharedFrontPublication(path,front,"naive",false);e!=nil{t.Fatal(e)}
 if e=FinishSharedFrontPublication(path,front,"naive",false);e!=nil{t.Fatal(e)}
 op();exclusive()
 ordinary,e:=LockSharedFrontMaintenance(path,false);if e!=nil{t.Fatal(e)};ordinary()
 if e=os.Chmod(path+".shared-front.maintenance.lock",0644);e!=nil{t.Fatal(e)}
 if ordinary,e=LockSharedFrontMaintenance(path,false);e==nil{ordinary();t.Fatal("unsafe maintenance lock accepted")}
}
