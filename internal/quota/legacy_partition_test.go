package quota

import (
 "context"
 "path/filepath"
 "testing"
 "time"
)

func TestSharedQuotaLegacyNativePartition(t *testing.T){
 ctx,s,dir,k:=newTestStore(t)
 if _,e:=s.InspectLegacyNative(ctx,k);e==nil{t.Fatal("unproven native authority accepted")}
 must(t,s.ReserveNative(ctx,k,"one","up",120));must(t,s.Settle(ctx,k,"one",120))
 before,e:=s.InspectLegacyNative(ctx,k);must(t,e)
 if before.Confirmed!=120||before.Pending!=0||before.Limit!=1000||before.Partitioned||before.Key!=k{t.Fatal("invalid baseline")}
 must(t,s.ReserveNative(ctx,k,"inflight","down",15))
 pending,e:=s.InspectLegacyNative(ctx,k);must(t,e)
 expiry:=time.Now().Add(time.Hour).Unix()
 if _,e=s.PartitionLegacyNative(ctx,k,"pending-cut",pending,600,expiry);e==nil{t.Fatal("pending ticket accepted")}
 must(t,s.Settle(ctx,k,"inflight",15))
 if _,e=s.PartitionLegacyNative(ctx,k,"stale-cut",before,600,expiry);e==nil{t.Fatal("stale sequence accepted")}
 b,e:=s.InspectLegacyNative(ctx,k);must(t,e)
 wrong:=b;wrong.Store="other-store"
 if _,e=s.PartitionLegacyNative(ctx,k,"other-db",wrong,600,expiry);e==nil{t.Fatal("foreign binding accepted")}
 if _,e=s.PartitionLegacyNative(ctx,k,"below-usage",b,134,expiry);e==nil{t.Fatal("usage discarded")}
 if _,e=s.PartitionLegacyNative(ctx,k,"grow",b,1001,expiry);e==nil{t.Fatal("increasing limit accepted")}
 out,e:=s.PartitionLegacyNative(ctx,k,"cut",b,600,expiry);must(t,e)
 if !out.Partitioned||out.Key!=k||out.Confirmed!=135||out.Pending!=0||out.Limit!=600||out.Expires!=expiry||out.Sequence!=b.Sequence+1{t.Fatal("partition did not preserve existing identity/usage")}
 if proof,e:=s.InspectPartitionedLegacy(ctx,k,"cut");e!=nil||proof!=out||proof.PartitionOperation!="cut"{t.Fatal("partition receipt not readable",e)}
 if _,e=s.InspectPartitionedLegacy(ctx,k,"foreign-cut");e==nil{t.Fatal("foreign partition receipt accepted")}
 if proof,e:=ReadPartitionedLegacy(ctx,dir,"test-server","test-store",k,"cut");e!=nil||proof!=out{t.Fatal("read-only partition proof differs",e)}
 if _,e:=ReadPartitionedLegacy(ctx,dir,"test-server","foreign",k,"cut");e==nil{t.Fatal("read-only foreign database accepted")}
 if _,e:=ReadPartitionedLegacy(ctx,dir,"test-server","test-store",k,"foreign-cut");e==nil{t.Fatal("read-only foreign receipt accepted")}
 if retry,e:=s.PartitionLegacyNative(ctx,k,"cut",b,600,expiry);e!=nil||retry!=out{t.Fatal("exact retry failed",e)}
 if _,e=s.PartitionLegacyNative(ctx,k,"cut",b,601,expiry);e==nil{t.Fatal("changed replay accepted")}
 if _,e=s.PartitionLegacyNative(ctx,k,"cut-again",out,500,expiry);e==nil{t.Fatal("second partition accepted")}
 must(t,s.ReserveNative(ctx,k,"rest","down",465))
 if e=s.ReserveNative(ctx,k,"over","up",1);e==nil{t.Fatal("local cap bypassed")}
 must(t,s.Settle(ctx,k,"rest",465))
 if e=s.NewPeriod(ctx,k,1000);e==nil{t.Fatal("old limit reopened")}
 if e=s.Renew(ctx,k,"legacy-renew","replacement",1000);e==nil{t.Fatal("uncoordinated renewal replaced escrow")}
 if e=s.CarryPeriod(ctx,k,"legacy-carry","replacement");e==nil{t.Fatal("uncoordinated carry replaced escrow")}
 if e=s.CloseFederatedPeriod(ctx,k,"legacy-close",600,expiry);e==nil{t.Fatal("uncoordinated closure accepted")}
 if e=s.Observe(ctx,k,"legacy-sample","core","epoch","up",0,10,1,false);e==nil{t.Fatal("new sampled authority accepted")}
 if e=s.ImportOpening(ctx,cp(k));e==nil{t.Fatal("new opening balance accepted")}
 recovered,e:=Open(ctx,dir,"test-server","test-store");must(t,e);defer recovered.Close()
 after,e:=recovered.InspectLegacyNative(ctx,k);must(t,e)
 if after.Confirmed!=600||after.Pending!=0||after.Limit!=600||!after.Partitioned{t.Fatal("partition lost after reopen")}
 if _,e=recovered.PartitionLegacyNative(ctx,k,"cut",b,600,expiry);e!=nil{t.Fatal("retry after further traffic failed",e)}
}

func TestSharedQuotaLegacyNativeRejectSampleAndExpiry(t *testing.T){
 ctx:=context.Background();dir:=filepath.Join(t.TempDir(),"quota")
 s,e:=Create(ctx,dir,"server","store");must(t,e);defer s.Close();must(t,s.FinishBootstrap(dir))
 sample:=Key{"sample","p1"}
 must(t,s.NewPeriod(ctx,sample,1000));must(t,s.ObservePair(ctx,sample,"sample-op","core","epoch",0,0,10,20,1))
 if _,e=s.InspectLegacyNative(ctx,sample);e==nil{t.Fatal("sampled authority accepted as strict native")}
 native:=Key{"native","p2"};expiry:=time.Now().Add(time.Hour).Unix()
 must(t,s.NewFederatedPeriod(ctx,native,1000,expiry));must(t,s.ReserveNative(ctx,native,"one","up",10));must(t,s.Settle(ctx,native,"one",10))
 b,e:=s.InspectLegacyNative(ctx,native);must(t,e)
 if _,e=s.PartitionLegacyNative(ctx,native,"extend",b,500,expiry+60);e==nil{t.Fatal("expiry changed")}
 if lim,e:=s.Limit(ctx,native);e!=nil||lim!=1000{t.Fatal("failed partition changed old limit",e)}
}
