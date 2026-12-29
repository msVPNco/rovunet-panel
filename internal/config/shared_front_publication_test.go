package config

import (
 "bytes"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "testing"
)

func sharedFrontTransactionFixture(t *testing.T)(*Config,string,[]byte,[]byte,[]byte){
 t.Helper()
 dir:=t.TempDir()
 path:=filepath.Join(dir,"config.json")
 front:=filepath.Join(dir,"front","Caddyfile")
 if e:=os.Mkdir(filepath.Dir(front),0700);e!=nil{t.Fatal(e)}
 cfg:=Default()
 cfg.Tunnels=[]TunnelConfig{{Tag:"naive",Transport:TransportNaive,Enabled:true,Backend:BackendSOCKS,Domain:"shared-fixture.example.com",Naive:&NaiveConfig{Port:443,Email:"owner@example.com",DecoyURL:"https://example.com",User:"fixture",Password:"fixture-only"}}}
 cfg.Users=[]UserConfig{{Username:"old-user",Password:"fixture-only",AccountID:"account-fixture",SubToken:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",QuotaGB:4,ExpiresAt:"2030-01-01T00:00:00Z"}}
 old,e:=json.MarshalIndent(cfg,"","  ");if e!=nil{t.Fatal(e)}
 old=append(append([]byte(nil),old[:len(old)-1]...),[]byte(",\n  \"unknown_metadata\":{\"version\":7}\n}\n")...)
 if e=os.WriteFile(path,old,0600);e!=nil{t.Fatal(e)}
 cfg,e=LoadFrom(path);if e!=nil{t.Fatal(e)}
 oldFront,newFront:=[]byte("existing fixture front\n"),[]byte("candidate fixture front\n")
 if e=os.WriteFile(front,oldFront,0600);e!=nil{t.Fatal(e)}
 return cfg,front,old,oldFront,newFront
}
func sharedFrontAssertBytes(t *testing.T,path string,want []byte){
 t.Helper();got,e:=os.ReadFile(path);if e!=nil||!bytes.Equal(got,want){t.Fatal("file differs",filepath.Base(path),e)}
}
func TestSharedQuotaFrontPublicationReplayRollback(t *testing.T){
 cfg,front,old,oldFront,newFront:=sharedFrontTransactionFixture(t);path:=cfg.Path()
 if e:=PrepareSharedFrontPublication(cfg,front,"naive",oldFront,newFront);e!=nil{t.Fatal(e)}
 journal:=sharedFrontJournalPath(path)
 st,e:=os.Stat(journal);if e!=nil||st.Mode().Perm()!=0600{t.Fatal("journal not private",e)}
 sharedFrontAssertBytes(t,path,old);sharedFrontAssertBytes(t,front,oldFront)
 if e=PrepareSharedFrontPublication(cfg,front,"naive",oldFront,newFront);!errors.Is(e,ErrSharedFrontPending){t.Fatal("duplicate journal accepted",e)}
 if e=cfg.Save();!errors.Is(e,ErrSharedFrontPending){t.Fatal("concurrent config saved",e)}
 if e=cfg.CommitQuiescedFile(func(*Config)error{t.Fatal("fenced work called");return nil});!errors.Is(e,ErrSharedFrontPending){t.Fatal("concurrent coordinated write allowed",e)}
 // Simulate process death directly after first atomic rename, before config.
 if e=os.WriteFile(front,newFront,0600);e!=nil{t.Fatal(e)}
 if e=FinishSharedFrontPublication(path,front,"naive",true);e==nil{t.Fatal("half publication accepted")}
 if e=ApplySharedFrontPublication(path,front,"naive",true);e!=nil{t.Fatal(e)}
 for i:=0;i<2;i++{if e=ApplySharedFrontPublication(path,front,"naive",true);e!=nil{t.Fatal(e)}}
 j,e:=loadSharedFrontJournal(path,front,"naive");if e!=nil{t.Fatal(e)}
 sharedFrontAssertBytes(t,path,j.NewConfig);sharedFrontAssertBytes(t,front,newFront)
 var before,after map[string]json.RawMessage
 if json.Unmarshal(old,&before)!=nil||json.Unmarshal(j.NewConfig,&after)!=nil{t.Fatal("read configs")}
 delete(after,"shared_subscription_front")
 b,_:=json.Marshal(before);a,_:=json.Marshal(after);if !bytes.Equal(b,a){t.Fatal("unrelated config metadata changed")}
 // Rollback preserves the old bytes, not reconstructed credentials.
 if e=ApplySharedFrontPublication(path,front,"naive",false);e!=nil{t.Fatal(e)}
 if e=ApplySharedFrontPublication(path,front,"naive",false);e!=nil{t.Fatal(e)}
 sharedFrontAssertBytes(t,path,old);sharedFrontAssertBytes(t,front,oldFront)
 if e=FinishSharedFrontPublication(path,front,"naive",false);e!=nil{t.Fatal(e)}
 if SharedFrontPublicationPending(path){t.Fatal("journal still present")}
 if e=PrepareSharedFrontPublication(cfg,front,"naive",oldFront,newFront);e!=nil{t.Fatal(e)}
 if e=ApplySharedFrontPublication(path,front,"naive",true);e!=nil{t.Fatal(e)}
 if e=FinishSharedFrontPublication(path,front,"naive",true);e!=nil{t.Fatal(e)}
 fresh,e:=LoadFrom(path);if e!=nil||fresh.SharedSubscriptionFront!="naive"||fresh.Users[0].SubToken!=cfg.Users[0].SubToken||fresh.Users[0].Password!=cfg.Users[0].Password{t.Fatal("activated config identity lost",e)}
 if e=cfg.Save();!errors.Is(e,ErrConcurrentChange){t.Fatal("stale config overwrote new route",e)}
}
func TestSharedQuotaFrontPublicationRejectUnknownState(t *testing.T){
 cfg,front,old,oldFront,newFront:=sharedFrontTransactionFixture(t);path:=cfg.Path()
 if e:=PrepareSharedFrontPublication(cfg,front,"other",oldFront,newFront);e==nil{t.Fatal("wrong front authority accepted")}
 if e:=PrepareSharedFrontPublication(cfg,front,"naive",[]byte("stale"),newFront);!errors.Is(e,ErrConcurrentChange){t.Fatal("stale plan accepted",e)}
 if e:=PrepareSharedFrontPublication(cfg,front,"naive",oldFront,newFront);e!=nil{t.Fatal(e)}
 if e:=ApplySharedFrontPublication(path,front,"other",true);e==nil{t.Fatal("wrong journal identity accepted")}
 // Foreign front bytes may be a newer admin change; don't overwrite them.
 foreign:=[]byte("foreign version")
 if e:=os.WriteFile(front,foreign,0600);e!=nil{t.Fatal(e)}
 for _,activate:=range []bool{true,false}{if e:=ApplySharedFrontPublication(path,front,"naive",activate);!errors.Is(e,ErrConcurrentChange){t.Fatal("unknown file adopted",e)}}
 sharedFrontAssertBytes(t,front,foreign);sharedFrontAssertBytes(t,path,old)
 if !SharedFrontPublicationPending(path){t.Fatal("journal discarded on conflict")}
 if e:=os.WriteFile(front,oldFront,0600);e!=nil{t.Fatal(e)}
 j,e:=loadSharedFrontJournal(path,front,"naive");if e!=nil{t.Fatal(e)}
 // New config/old front is impossible for this ordering.
 if e=os.WriteFile(path,j.NewConfig,0600);e!=nil{t.Fatal(e)}
 if e=ApplySharedFrontPublication(path,front,"naive",false);!errors.Is(e,ErrConcurrentChange){t.Fatal("impossible pair accepted",e)}
 sharedFrontAssertBytes(t,path,j.NewConfig);sharedFrontAssertBytes(t,front,oldFront)
 if e=os.WriteFile(path,old,0600);e!=nil{t.Fatal(e)}
 if e=os.Chmod(sharedFrontJournalPath(path),0644);e!=nil{t.Fatal(e)}
 if e=ApplySharedFrontPublication(path,front,"naive",true);e==nil{t.Fatal("unsafe journal accepted")}
}

func TestSharedQuotaFrontJournalSampleAuthority(t *testing.T){
 cfg,front,_,oldFront,newFront:=sharedFrontTransactionFixture(t);path:=cfg.Path()
 for _,samples:=range [][]string{{},{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json"},{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/../bad"},{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"}}{
  if e:=PrepareSharedFrontPublication(cfg,front,"naive",oldFront,newFront,samples...);e==nil{t.Fatal("invalid baseline accepted")}
  if SharedFrontPublicationPending(path){t.Fatal("invalid sample created journal")}
 }
 name:="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.windows.json"
 if e:=PrepareSharedFrontPublication(cfg,front,"naive",oldFront,newFront,name);e!=nil{t.Fatal(e)}
 plan,e:=InspectSharedFrontPublication(path,front,"naive");if e!=nil||len(plan.LegacySamples)!=1||plan.LegacySamples[0]!=name{t.Fatal("baseline not retained",e)}
 if e=ApplySharedFrontPublication(path,front,"naive",true);e!=nil{t.Fatal(e)}
 plan,e=InspectSharedFrontPublication(path,front,"naive");if e!=nil||plan.OldConfig.SharedSubscriptionFront!=""||plan.LegacySamples[0]!=name{t.Fatal("old authority lost",e)}
 if e=ApplySharedFrontPublication(path,front,"naive",false);e!=nil{t.Fatal(e)}
 if e=FinishSharedFrontPublication(path,front,"naive",false);e!=nil{t.Fatal(e)}
}
