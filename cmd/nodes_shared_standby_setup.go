//go:build linux

package cmd

import (
 "bytes"
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"

 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
)

// Both records contain the exact signed profile. The ready record is
// durable BEFORE the first network send; after it exists Init is forbidden.
func checkPrimarySetupSeal(dir string, raw []byte) error {
 staged,e:=candidateRead(filepath.Join(dir,managerStandbySetupName),16<<10)
 ready,x:=candidateRead(filepath.Join(dir,managerStandbySetupReadyName),16<<10)
 if os.IsNotExist(e)&&os.IsNotExist(x){return nil} // older local preview fixture
 if e!=nil||x!=nil||!bytes.Equal(staged,raw)||!bytes.Equal(ready,raw){
  return errors.New("primary standby setup incomplete or inconsistent")
 }
 return nil
}

// Owner-local setup, with independently provisioned receiver pins and
// dedicated SSH key supplied in private local files. Never provisions
// remote access or accepts secrets over the management network.
func activatePrimaryStandby(ctx context.Context,dir string,profile managerStandbyProfile,private []byte) error {
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return e};defer unlock()
 l,key,e:=loadManagerRaw(dir);if e!=nil{return e}
 if e=validateManagerStandbyLedger(dir,l);e!=nil{return e}
 p,e:=primaryReplicaFromProfile(profile,key,private);if e!=nil{return e}
 raw,e:=sharedquota.Sign(profile,key);if e!=nil{return e}
 staged,e:=candidateRead(filepath.Join(dir,managerStandbySetupName),16<<10)
 if os.IsNotExist(e){
  on,x:=managerStandbyPresence(dir);if x!=nil{return x};if on{return errors.New("existing standby authority cannot be initialized")}
  if e=candidatePut(dir,managerStandbySetupName,raw);e!=nil{return e}
 }else if e!=nil||!bytes.Equal(staged,raw){return errors.New("conflicting standby setup")}
 // A planned handover can never be undone by this command.
 for _,name:=range []string{sharedquota.PrimaryStandbyFreezeName,sharedquota.PrimaryStandbyHandoverProposalName,sharedquota.PrimaryStandbyHandoverReceiptName}{
  if _,e=os.Lstat(filepath.Join(dir,name));!os.IsNotExist(e){return errors.New("standby primary authority already frozen or handed over")}
 }
 ready,e:=candidateRead(filepath.Join(dir,managerStandbySetupReadyName),16<<10)
 if os.IsNotExist(e){
  if e=candidatePut(dir,managerStandbyTransportKey,private);e!=nil{return e}
  if e=candidatePut(dir,managerStandbyProfileName,raw);e!=nil{return e}
  journal:=filepath.Join(dir,sharedquota.PrimaryStandbyDirectoryName)
  if e=os.Mkdir(journal,0700);e!=nil&&!os.IsExist(e){return e}
  if e=secureDirectory(journal);e!=nil{return e}
  if e=candidateSyncDir(dir);e!=nil{return e}
  if e=p.Init(dir);e!=nil{return e}
  if e=candidatePut(dir,managerStandbySetupReadyName,raw);e!=nil{return e}
 }else{
  if e!=nil||!bytes.Equal(ready,raw){return errors.New("invalid standby setup seal")}
  // No reconstruction of missing head, profile or key after the first
  // possible send, even with owner confirmation.
  persisted,x:=candidateRead(filepath.Join(dir,managerStandbyTransportKey),128<<10)
  if x!=nil||!bytes.Equal(persisted,private){return errors.New("retained standby SSH identity required")}
 }
 actual,e:=loadManagerReplica(dir,key);if e!=nil||actual==nil{return errors.New("standby setup could not be verified")}
 if e=actual.Recover(ctx,dir);e!=nil{return e}
 if _,e=actual.ReadCommitted(dir);e==nil{return nil}
 // Seq zero is intentionally not readable. The unchanged ledger becomes
 // visible only after its first exact durable independent ACK.
 l,_,e=loadManagerRaw(dir);if e!=nil{return e}
 if e=actual.Commit(ctx,dir,l,l);e!=nil{return e}
 _,e=actual.ReadCommitted(dir);return e
}

func newPrimaryStandbySetupCommand(dir *string)*cobra.Command{
 var profilePath,keyPath,confirm string
 c:=&cobra.Command{Use:"standby-primary-setup-preview",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="enable-ack-required-primary"{return errors.New("explicit standby setup confirmation required")}
  if !filepath.IsAbs(profilePath)||filepath.Clean(profilePath)!=profilePath||!filepath.IsAbs(keyPath)||filepath.Clean(keyPath)!=keyPath{return errors.New("canonical absolute private inputs required")}
  raw,e:=candidateRead(profilePath,16<<10);if e!=nil{return errors.New("private standby profile input unavailable")}
  var profile managerStandbyProfile
  if e=sharedquota.Strict(raw,&profile);e!=nil{return errors.New("invalid standby profile input")}
  private,e:=candidateRead(keyPath,128<<10);if e!=nil{return errors.New("private standby SSH input unavailable")}
  if e=activatePrimaryStandby(c.Context(),*dir,profile,private);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Primary standby initial checkpoint acknowledged; future mutations require durable replication.")
  return nil
 }}
 c.Flags().StringVar(&profilePath,"profile-file","","Private local JSON profile with independent receiver pins")
 c.Flags().StringVar(&keyPath,"ssh-key-file","","Dedicated private SSH key (local file)")
 c.Flags().StringVar(&confirm,"confirm","","Explicit setup confirmation")
 return c
}
