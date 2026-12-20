package quota

import (
 "context"
 "path/filepath"
 "testing"
 "time"
)
func TestSharedQuotaLeaseIsFiniteExpiresAndCannotReopen(t *testing.T){
 ctx:=context.Background();dir:=filepath.Join(t.TempDir(),"db")
 s,e:=Create(ctx,dir,"server","store");if e!=nil{t.Fatal(e)};defer s.Close()
 if e=s.FinishBootstrap(dir);e!=nil{t.Fatal(e)}
 k:=Key{Account:"test-account",Period:"test-period"}
 until:=time.Now().Add(time.Hour).Unix()
 if e=s.NewFederatedPeriod(ctx,k,100,until);e!=nil{t.Fatal(e)}
 if e=s.NewFederatedPeriod(ctx,k,100,until);e!=nil{t.Fatal(e)}
 if e=s.NewFederatedPeriod(ctx,k,101,until);e==nil{t.Fatal("changed limit replay accepted")}
 if e=s.ReserveNative(ctx,k,"one","up",80);e!=nil{t.Fatal(e)}
 if e=s.ReserveNative(ctx,k,"two","down",21);e==nil{t.Fatal("overspent lease")}
 if e=s.CloseFederatedPeriod(ctx,k,"close",100,until);e!=nil{t.Fatal(e)}
 if e=s.CloseFederatedPeriod(ctx,k,"close",100,until);e!=nil{t.Fatal(e)}
 if e=s.ReserveNative(ctx,k,"three","up",1);e==nil{t.Fatal("closed period admitted")}
 if e=s.NewFederatedPeriod(ctx,k,100,until);e==nil{t.Fatal("closed period reopened")}
 expired:=Key{Account:"expired-account",Period:"expired-period"}
 if e=s.NewFederatedPeriod(ctx,expired,100,time.Now().Add(-time.Hour).Unix());e!=nil{t.Fatal(e)}
 if e=s.ReserveNative(ctx,expired,"expired","up",1);e==nil{t.Fatal("expired period admitted")}
}
