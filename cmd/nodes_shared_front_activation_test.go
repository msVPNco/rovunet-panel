package cmd

import (
 "bytes"
 "context"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
)
func sharedFrontCLITransactionFixture(t *testing.T)(string,string,[]byte,[]byte,[]byte){
 t.Helper()
 dir:=t.TempDir();path:=filepath.Join(dir,"config.json");front:=filepath.Join(dir,"Caddyfile")
 cfg:=config.Default()
 cfg.Tunnels=[]config.TunnelConfig{{Tag:"naive",Transport:config.TransportNaive,Enabled:true,Backend:config.BackendSOCKS,Domain:"shared-fixture.example.com",Naive:&config.NaiveConfig{Port:443,Email:"owner@example.com",DecoyURL:"https://example.com",User:"fixture",Password:"fixture-only"}}}
 cfg.Users=[]config.UserConfig{{Username:"old-user",Password:"fixture-only",AccountID:"account-fixture",SubToken:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",QuotaGB:4,ExpiresAt:"2030-01-01T00:00:00Z"}}
 if e:=cfg.SaveTo(path);e!=nil{t.Fatal(e)}
 old,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 oldFront,newFront:=[]byte("existing fixture front\n"),[]byte("candidate fixture front\n")
 if e=os.WriteFile(front,oldFront,0600);e!=nil{t.Fatal(e)}
 if e=config.PrepareSharedFrontPublication(cfg,front,"naive",oldFront,newFront,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json");e!=nil{t.Fatal(e)}
 return path,front,old,oldFront,newFront
}
func assertSharedFrontCLIBytes(t *testing.T,path string,want []byte){
 t.Helper()
 b,e:=os.ReadFile(path);if e!=nil||!bytes.Equal(b,want){t.Fatal("unexpected persisted bytes",filepath.Base(path),e)}
}
func TestSharedQuotaFrontCLITransaction(t *testing.T){
 for _,scenario:=range []string{"success","restart-fail","proof-fail","rollback-fail","guard-fail","canceled"}{
  t.Run(scenario,func(t *testing.T){
   path,front,old,oldFront,newFront:=sharedFrontCLITransactionFixture(t)
   defer func(){if t.Failed(){t.Log("fixture never runs systemctl or connects outside the test")}}()
   ctx,cancel:=context.WithCancel(context.Background());defer cancel()
   calls:=[]string{}
   runtime:=sharedFrontRuntime{
    rollbackGuard:func(c context.Context)error{
     calls=append(calls,"guard")
     if c.Err()!=nil{t.Fatal("rollback inherited canceled activation")}
     if scenario=="guard-fail"{return errors.New("fixture foreign unit")}
     return nil
    },
    restart:func(c context.Context,recovery bool)error{
     if !config.SharedFrontPublicationPending(path){t.Fatal("journal absent before runtime operation")}
     // Actual config and Caddyfile must be an exact pair before restart.
     fresh,e:=config.LoadFrom(path);if e!=nil{t.Fatal(e)}
     if recovery{
      calls=append(calls,"old-restart")
      if fresh.SharedSubscriptionFront!=""{t.Fatal("rollback config not restored")}
      assertSharedFrontCLIBytes(t,path,old);assertSharedFrontCLIBytes(t,front,oldFront)
      if scenario=="rollback-fail"{return errors.New("fixture rollback failed")}
      return nil
     }
     calls=append(calls,"new-restart")
     if fresh.SharedSubscriptionFront!="naive"{t.Fatal("activation config not selected")}
     assertSharedFrontCLIBytes(t,front,newFront)
     if scenario=="canceled"{cancel();return c.Err()}
     if scenario=="restart-fail"||scenario=="rollback-fail"||scenario=="guard-fail"{return errors.New("fixture restart failed")}
     return nil
    },
    prove:func(c context.Context,activated bool)(sharedFrontHTTPProof,error){
     if !config.SharedFrontPublicationPending(path){t.Fatal("journal removed before HTTP proof")}
     if activated{
      calls=append(calls,"new-proof")
      if scenario=="proof-fail"{return sharedFrontHTTPProof{},errors.New("fixture HTTP mismatch")}
     }else{calls=append(calls,"old-proof")}
     return sharedFrontHTTPProof{LegacyResources:1},nil
    },
   }
   proof,e:=activatePreparedSharedFront(ctx,path,front,"naive",runtime)
   if scenario=="success"{
    if e!=nil||proof.LegacyResources!=1||config.SharedFrontPublicationPending(path)||strings.Join(calls,",")!="new-restart,new-proof"{t.Fatal("success not committed",calls,e)}
    assertSharedFrontCLIBytes(t,front,newFront);return
   }
   if e==nil{t.Fatal("failure reported success")}
   pending:=config.SharedFrontPublicationPending(path)
   if scenario=="rollback-fail"||scenario=="guard-fail"{
    if !pending{t.Fatal("unproved rollback discarded journal")}
    // Restart recovery with a new verified runtime; the same journal and
    // exact legacy resource baseline must survive the earlier failure.
    plan,e:=config.InspectSharedFrontPublication(path,front,"naive")
    if e!=nil||len(plan.LegacySamples)!=1||plan.LegacySamples[0]!="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"{t.Fatal("recovery baseline lost",e)}
    runtime.rollbackGuard=func(context.Context)error{return nil}
    runtime.restart=func(_ context.Context,recovery bool)error{
     if !recovery{t.Fatal("recovery attempted activation")}
     assertSharedFrontCLIBytes(t,path,old);assertSharedFrontCLIBytes(t,front,oldFront);return nil
    }
    if _,e=rollbackPreparedSharedFront(context.Background(),path,front,"naive",runtime);e!=nil{t.Fatal(e)}
   }else if pending{t.Fatal("verified rollback left journal")}
   if config.SharedFrontPublicationPending(path){t.Fatal("verified recovery left journal")}
   assertSharedFrontCLIBytes(t,path,old);assertSharedFrontCLIBytes(t,front,oldFront)
  })
 }
}
func TestSharedQuotaFrontCLIConfirmation(t *testing.T){
 dir:=managerRoot
 for _,recovery:=range []bool{false,true}{
  command:=newSharedSubscriptionActivationCommand(&dir,recovery)
  command.SetArgs([]string{"--front","naive"})
  if e:=command.Execute();e==nil||!strings.Contains(e.Error(),"--confirm"){t.Fatal("unconfirmed change accepted",e)}
 }
}
