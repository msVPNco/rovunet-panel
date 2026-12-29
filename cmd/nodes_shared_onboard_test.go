package cmd

import(
 "context"
 "errors"
 "time"
 "testing"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)
func TestSharedQuotaDedicatedCandidate(t *testing.T){
 cfg:=&config.Config{ServerID:sharedquota.ID()}
 if !dedicatedNode(cfg){t.Fatal("empty candidate refused")}
 cfg.Users=[]config.UserConfig{{Username:"legacy"}}
 if dedicatedNode(cfg){t.Fatal("legacy user accepted")}
 cfg.Users[0].FederationGrant=sharedquota.ID()
 if !dedicatedNode(cfg){t.Fatal("federation retry refused")}
 cfg.Archived=[]config.ArchivedUser{{UserConfig:config.UserConfig{Username:"previous"}}}
 if dedicatedNode(cfg){t.Fatal("legacy archived account accepted")}
 cfg.Archived[0].FederationGrant=sharedquota.ID()
 if !dedicatedNode(cfg){t.Fatal("federation archive refused")}
 cfg.RecoverySealed=true
 if dedicatedNode(cfg){t.Fatal("sealed node accepted")}
}

func TestSharedQuotaBoundedReadinessWait(t *testing.T){
 calls:=0
 if e:=waitLocalReadiness(context.Background(),time.Second,time.Millisecond,func(context.Context)error{calls++;if calls<3{return errors.New("certificate pending")};return nil});e!=nil||calls!=3{t.Fatal("readiness retry failed",calls,e)}
 calls=0
 if e:=waitLocalReadiness(context.Background(),0,time.Millisecond,func(context.Context)error{calls++;return errors.New("not ready")});e==nil||calls!=1{t.Fatal("immediate readiness changed",calls,e)}
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 if e:=waitLocalReadiness(ctx,time.Second,time.Millisecond,func(ctx context.Context)error{return ctx.Err()});e==nil{t.Fatal("cancelled readiness accepted")}
 if e:=waitLocalReadiness(context.Background(),121*time.Second,time.Millisecond,func(context.Context)error{t.Fatal("unbounded wait permitted");return nil});e==nil{t.Fatal("invalid wait accepted")}
}

func TestSharedQuotaNativeOnboardFlags(t *testing.T){
 dir:=t.TempDir()
 ready,native:=newOnboardReadyCommand(&dir),newOnboardNativeCommand(&dir)
 if ready.Name()==native.Name()||ready.Flags().Lookup("domain")!=nil{t.Fatal("ready-only command silently changed")}
 for _,name:=range []string{"ip","sha256","fingerprint","domain","acme-email"}{
  flag:=native.Flags().Lookup(name)
  if flag==nil||len(flag.Annotations["cobra_annotation_bash_completion_one_required_flag"])==0{t.Fatal("required native onboarding flag absent",name)}
 }
}
