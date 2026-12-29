package cmd

import (
 "bytes"
 "context"
 "errors"
 "fmt"
 "path/filepath"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/transport"
 "github.com/spf13/cobra"
)

type sharedFrontRuntime struct{
 rollbackGuard func(context.Context)error
 restart func(context.Context,bool)error
 prove func(context.Context,bool)(sharedFrontHTTPProof,error)
}

// Called only under exclusive maintenance and operation leases. Apply and
// Finish hold the config writer lock briefly, never during systemctl/HTTP.
// A canceled activation still attempts a bounded rollback using a fresh
// context. If recovery cannot be proved, preserve the journal for the owner.
func rollbackPreparedSharedFront(ctx context.Context,path,front,tag string,runtime sharedFrontRuntime)(sharedFrontHTTPProof,error){
 var proof sharedFrontHTTPProof
 if e:=runtime.rollbackGuard(ctx);e!=nil{return proof,e}
 if e:=config.ApplySharedFrontPublication(path,front,tag,false);e!=nil{return proof,e}
 if e:=runtime.restart(ctx,true);e!=nil{return proof,e}
 proof,e:=runtime.prove(ctx,false);if e!=nil{return proof,e}
 if e=config.FinishSharedFrontPublication(path,front,tag,false);e!=nil{return proof,e}
 return proof,nil
}
func activatePreparedSharedFront(ctx context.Context,path,front,tag string,runtime sharedFrontRuntime)(sharedFrontHTTPProof,error){
 var proof sharedFrontHTTPProof
 e:=config.ApplySharedFrontPublication(path,front,tag,true)
 if e==nil{e=runtime.restart(ctx,false)}
 if e==nil{proof,e=runtime.prove(ctx,true)}
 if e==nil{
  if e=config.FinishSharedFrontPublication(path,front,tag,true);e!=nil{return proof,errors.New("new runtime verified but journal commit uncertain; inspect pending state before changes")}
  return proof,nil
 }
 // No raw transport error (which could contain private data) is emitted.
 rollback,cancel:=context.WithTimeout(context.Background(),3*time.Minute);defer cancel()
 if _,rerr:=rollbackPreparedSharedFront(rollback,path,front,tag,runtime);rerr!=nil{
  return sharedFrontHTTPProof{},errors.New("activation failed and rollback could not be verified; inspect pending journal and run recover-subscription")
 }
 return sharedFrontHTTPProof{},errors.New("activation failed; previous front, configuration and HTTPS resources restored and verified")
}
func lockSharedFrontCLI(dir,tag string)(func(),error){
 if e:=requireNoManagerStandby(dir);e!=nil{return nil,e}
 if dir!=managerRoot||config.ValidateTagName(tag)!=nil{return nil,errors.New("canonical installed coordinator and front tag required")}
 if e:=trustedCoordinatorExecutable();e!=nil{return nil,e}
 maintenance,e:=config.LockSharedFrontMaintenance(config.DefaultConfigFile,true);if e!=nil{return nil,e}
 operation,e:=config.LockSharedFrontOperation(config.DefaultConfigFile);if e!=nil{maintenance();return nil,e}
 return func(){operation();maintenance()},nil
}
func installedSharedFrontRuntime(dir,tag,domain,path string,samples []string)sharedFrontRuntime{
 return sharedFrontRuntime{
  rollbackGuard:func(ctx context.Context)error{
   if _,e:=sharedFrontRestartTarget(ctx,tag,path,true);e!=nil{return e}
   cfg,e:=config.Load();if e!=nil{return errors.New("installed configuration unavailable")}
   return handlers.CheckSharedFrontBootReady(cfg)
  },
  restart:func(ctx context.Context,recovery bool)error{
   return restartSharedFront(ctx,tag,domain,path,recovery)
  },
  prove:func(ctx context.Context,activated bool)(sharedFrontHTTPProof,error){
   var zero sharedFrontHTTPProof
   cfg,e:=config.Load();if e!=nil{return zero,errors.New("installed configuration unavailable")}
   want:="";if activated{want=tag}
   if cfg.SharedSubscriptionFront!=want{return zero,errors.New("unexpected persisted front authority")}
   if activated{
    if e=exactCoordinatorUnit(coordinatorUnitPath,coordinatorUnitBody());e!=nil{return zero,e}
    if e=verifyCoordinatorRunning(ctx);e!=nil{return zero,e}
   }
   proof,e:=verifySharedFrontHTTP(ctx,cfg,dir,domain,activated,samples)
   if e!=nil{return zero,e}
   if proof.LegacyResources!=len(samples)||(activated&&proof.CoordinatorResources!=4){return zero,errors.New("incomplete runtime resource proof")}
   if e=checkInstalledSharedFront(ctx,tag,domain,path);e!=nil{return zero,e}
   return proof,nil
  },
 }
}
func activateInstalledSharedFront(ctx context.Context,dir,tag string)(sharedFrontHTTPProof,error){
 var proof sharedFrontHTTPProof
 unlock,e:=lockSharedFrontCLI(dir,tag);if e!=nil{return proof,e};defer unlock()
 if config.SharedFrontPublicationPending(config.DefaultConfigFile){return proof,config.ErrSharedFrontPending}
 plan,e:=prepareSharedSubscriptionActivation(ctx,dir,tag);if e!=nil{return proof,e}
 baseline,e:=verifySharedFrontHTTP(ctx,plan.cfg,dir,plan.domain,false,nil);if e!=nil{return proof,e}
 if e=handlers.CheckSharedFrontBootReady(plan.cfg);e!=nil{return proof,e}
 if e=checkInstalledSharedFront(ctx,tag,plan.domain,plan.path);e!=nil{return proof,e}
 if e=config.PrepareSharedFrontPublication(plan.cfg,plan.path,tag,plan.old,plan.next,baseline.LegacySamples...);e!=nil{return proof,e}
 return activatePreparedSharedFront(ctx,config.DefaultConfigFile,plan.path,tag,installedSharedFrontRuntime(dir,tag,plan.domain,plan.path,baseline.LegacySamples))
}
func recoverInstalledSharedFront(ctx context.Context,dir,tag string)(sharedFrontHTTPProof,error){
 var proof sharedFrontHTTPProof
 unlock,e:=lockSharedFrontCLI(dir,tag);if e!=nil{return proof,e};defer unlock()
 path:=filepath.Join(config.TunnelDir(tag),"Caddyfile")
 plan,e:=config.InspectSharedFrontPublication(config.DefaultConfigFile,path,tag);if e!=nil{return proof,e}
 // Do not trust a journal-only Caddyfile: regenerate both exact versions
 // from the recorded prior authority. Only rollback is offered after a
 // process interruption; activation requires a new successful preflight.
 next,e:=transport.PlanSharedSubscriptionActivation(plan.OldConfig,tag,plan.OldFront)
 if e!=nil||!bytes.Equal(next,plan.NewFront){return proof,errors.New("pending front differs from reviewed generator; retained")}
 domain:=plan.OldConfig.GetTunnel(tag).Domain
 if _,e=sharedFrontRestartTarget(ctx,tag,path,true);e!=nil{return proof,e}
 if e=validateSharedFrontCandidate(ctx,path,plan.OldFront);e!=nil{return proof,e}
 return rollbackPreparedSharedFront(ctx,config.DefaultConfigFile,path,tag,installedSharedFrontRuntime(dir,tag,domain,path,plan.LegacySamples))
}
func newSharedSubscriptionActivationCommand(dir *string,recovery bool)*cobra.Command{
 var tag string;var confirm bool
 use,short:="activate-subscription","Activate the existing shared HTTPS front (controlled restart)"
 if recovery{use,short="recover-subscription","Restore the prior exact HTTPS front from an interrupted activation"}
 c:=&cobra.Command{Use:use,Short:short,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if !confirm{return errors.New("explicit --confirm required; existing front may briefly restart")}
  var proof sharedFrontHTTPProof;var e error
  if recovery{proof,e=recoverInstalledSharedFront(c.Context(),*dir,tag)}else{proof,e=activateInstalledSharedFront(c.Context(),*dir,tag)}
  if e!=nil{return e}
  if recovery{fmt.Fprintf(c.OutOrStdout(),"Prior front restored and verified; legacy samples=%d\n",proof.LegacyResources)
  }else{fmt.Fprintf(c.OutOrStdout(),"Shared front enabled and verified; legacy samples=%d coordinator resources=%d known coordinator account=%t\n",proof.LegacyResources,proof.CoordinatorResources,proof.KnownCoordinator)}
  return nil
 }}
 c.Flags().StringVar(&tag,"front","","Existing first legacy TLS front tag");_ = c.MarkFlagRequired("front")
 c.Flags().BoolVar(&confirm,"confirm",false,"Explicitly allow controlled restart of the existing front")
 return c
}
