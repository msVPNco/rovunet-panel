//go:build linux

package cmd

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "os/exec"
 "os/user"
 "path/filepath"
 "strconv"
 "strings"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/menu"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
)

type replicaStatusOutput struct{bytes.Buffer}
func (b *replicaStatusOutput) Write(p []byte)(int,error){
 if len(p)>256-b.Len(){return 0,errors.New("replica status exceeds metadata limit")}
 return b.Buffer.Write(p)
}

// Root receives only fixed, bounded metadata from the independent local
// receiver UID; the receiver's age/ACK secret and ledger never cross the pipe.
func localReplicaStatus(ctx context.Context,genesis bool)(sharedquota.ReplicaLocalStatus,error){
 var zero sharedquota.ReplicaLocalStatus
 if os.Geteuid()!=0{return zero,errors.New("local administrator required")}
 account,command:=standbyReceiverUser,"standby-receiver-status-local"
 if genesis{account,command=genesisReceiverUser,"standby-genesis-status-local"}
 ctx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 c:=exec.CommandContext(ctx,"/usr/sbin/runuser","-u",account,"--","/usr/local/bin/rovunet",command)
 c.Dir="/";c.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C"}
 var out replicaStatusOutput
 c.Stdout=&out;c.Stderr=io.Discard
 if e:=c.Run();e!=nil{return zero,errors.New("local replica status unavailable")}
 var result sharedquota.ReplicaLocalStatus
 if out.Len()>256||sharedquota.Strict(out.Bytes(),&result)!=nil||(result.Sequence==0)!=(result.CommitUnix==0)||result.CommitUnix<0{return zero,errors.New("invalid local replica metadata")}
 return result,nil
}

func newLocalReplicaStatusCommand(genesis bool)*cobra.Command{
 account,command,dir:=standbyReceiverUser,"standby-receiver-status-local",sharedquota.StandbyReceiverDirectory
 if genesis{account,command,dir=genesisReceiverUser,"standby-genesis-status-local",sharedquota.SuccessorGenesisReceiverDirectory}
 return &cobra.Command{Use:command,Hidden:true,Args:cobra.NoArgs,PersistentPreRunE:func(_ *cobra.Command,_ []string)error{return nil},
 RunE:func(c *cobra.Command,_ []string)error{
  if os.Geteuid()==0||os.Getenv("SSH_ORIGINAL_COMMAND")!=""{return errors.New("dedicated local identity required")}
  u,e:=user.LookupId(strconv.Itoa(os.Geteuid()));if e!=nil||u.Username!=account{return errors.New("dedicated local identity required")}
  st,e:=os.Stdout.Stat();if e!=nil||st.Mode()&os.ModeNamedPipe==0{return errors.New("local output pipe required")}
  result,e:=sharedquota.InspectLocalReplica(dir,genesis);if e!=nil{return errors.New("local replica checkpoint unavailable")}
  return json.NewEncoder(c.OutOrStdout()).Encode(result)
 }}
}
func init(){rootCmd.AddCommand(newLocalReplicaStatusCommand(false),newLocalReplicaStatusCommand(true))}

func menuManagerStandbyStatus(dir string) menu.VPSStandbyStatus {
 v:=menu.VPSStandbyStatus{Role:"unavailable"}
 on,e:=managerStandbyPresence(dir);if e!=nil{return v}
 if !on{
  if _,e=os.Lstat(dir);os.IsNotExist(e){v.Role="none";return v}
  if _,_,e=loadManager(dir);e==nil{v.Role="standalone";v.SetupAllowed=true}
  return v
 }
 succ,e:=managerSuccessorPresence(dir);if e!=nil{return v}
 if succ{
  primary,e:=managerPrimaryStandbyPresence(dir);if e!=nil||primary{return v}
  if _,e=os.Lstat(filepath.Join(dir,managerSuccessorProfileName));os.IsNotExist(e){v.Role="candidate";return v}
  runtime,e:=loadManagerSuccessor(dir);if e!=nil||runtime==nil{return v}
  cp,at,e:=runtime.journal.OperationalPosition(runtime.dir)
  if e!=nil||runtime.validate(dir,cp.Ledger)!=nil{return v}
  v.Role="successor";v.Sequence=cp.Sequence;v.CommitTime=at.Format(time.RFC3339);return v
 }
 // Recovery uses the exact original private files; never retry a frozen,
 // sealed, unknown or mixed authority through primary setup.
 v.Role="primary-pending"
 if _,e=candidateRead(filepath.Join(dir,managerStandbySetupName),16<<10);e==nil{
  v.SetupAllowed=true
  for _,name:=range []string{sharedquota.PrimaryStandbyFreezeName,sharedquota.PrimaryStandbyHandoverProposalName,sharedquota.PrimaryStandbyHandoverReceiptName}{
   if _,e=os.Lstat(filepath.Join(dir,name));!os.IsNotExist(e){v.SetupAllowed=false}
  }
 }
 key,e:=readSeed(filepath.Join(dir,"manager.key"));if e!=nil{return v}
 replica,e:=loadManagerReplica(dir,key);if e!=nil||replica==nil{return v}
 pos,e:=replica.Position(dir);if e!=nil{return v}
 v.SetupAllowed=false;v.Role="primary"
 if pos.Frozen{v.Role="frozen"}
 if pos.HandoverSealed{v.Role="sealed"}
 v.Sequence=pos.Sequence;v.CommitTime=pos.LocalCommitTime.Format(time.RFC3339)
 return v
}

func menuStandbyStatus(dir string)menu.VPSStandbyStatus{
 v:=menuManagerStandbyStatus(dir)
 if dir!=managerRoot{return v}
 for _,genesis:=range []bool{false,true}{
  path:=sharedquota.StandbyReceiverDirectory;if genesis{path=sharedquota.SuccessorGenesisReceiverDirectory}
  if _,e:=os.Lstat(path);os.IsNotExist(e){continue}
  role:="receiver";if genesis{role="genesis-receiver"}
  row:=menu.VPSReplicaRow{Role:role,State:"unavailable"}
  result,e:=localReplicaStatus(context.Background(),genesis)
  if e==nil{
   row.State="awaiting";row.Sequence=result.Sequence
   if result.Sequence>0{row.State="verified";row.CommitTime=time.Unix(result.CommitUnix,0).UTC().Format(time.RFC3339)}
  }
  v.Replicas=append(v.Replicas,row)
 }
 // A receiver-only host must not accidentally initialize a new coordinator
 // from the ordinary preview menu. There is no automatic failover.
 if v.Role=="none"&&len(v.Replicas)>0{v.Role="receiver-only"}
 return v
}

func setupMenuStandby(dir,profile,key string)error{
 if os.Geteuid()!=0{return errors.New("local administrator required")}
 for _,path:=range []string{profile,key}{
  if !filepath.IsAbs(path)||filepath.Clean(path)!=path||strings.ContainsAny(path,"\r\n\x00"){return errors.New("invalid private local input path")}
 }
 if profile==key{return errors.New("independent local inputs required")}
 if !menuManagerStandbyStatus(dir).SetupAllowed{return errors.New("primary setup unavailable")}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 return runVPSMenuCommand(ctx,dir,"standby-primary-setup-preview","--profile-file="+profile,"--ssh-key-file="+key,"--confirm=enable-ack-required-primary")
}
