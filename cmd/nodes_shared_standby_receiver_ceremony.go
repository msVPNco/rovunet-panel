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
 "strconv"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
)

type localCeremonyOutput struct{bytes.Buffer}
func (b *localCeremonyOutput) Write(p []byte)(int,error){
 if len(p)>sharedquota.MaxLocalReceiverCeremony-b.Len(){return 0,errors.New("local ceremony response exceeds limit")}
 return b.Buffer.Write(p)
}
func callLocalReceiverCeremony(ctx context.Context,q sharedquota.LocalReceiverCeremonyRequest)(sharedquota.LocalReceiverCeremonyResponse,error){
 var r sharedquota.LocalReceiverCeremonyResponse
 if os.Geteuid()!=0{return r,errors.New("candidate requires local administrator")}
 raw,e:=json.Marshal(q);if e!=nil||len(raw)>sharedquota.MaxLocalReceiverCeremony{return r,errors.New("invalid local ceremony input size")}
 ctx,cancel:=context.WithTimeout(ctx,45*time.Second);defer cancel()
 // Do not invoke a shell or use a caller-supplied executable/path. The
 // root process never reads the old age or ACK secret. Only a bounded
 // local anonymous pipe carries the terminal ledger and signed proof.
 cmd:=exec.CommandContext(ctx,"/usr/sbin/runuser","-u",standbyReceiverUser,"--","/usr/local/bin/rovunet","standby-receiver-ceremony-local")
 cmd.Dir="/"
 cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C"}
 cmd.Stdin=bytes.NewReader(raw)
 var out localCeremonyOutput;cmd.Stdout=&out;cmd.Stderr=io.Discard
 if e=cmd.Run();e!=nil{return r,errors.New("local dedicated receiver ceremony unavailable")}
 if sharedquota.Strict(out.Bytes(),&r)!=nil||sharedquota.VerifyLocalReceiverCeremony(q,r)!=nil{return sharedquota.LocalReceiverCeremonyResponse{},errors.New("local terminal ceremony proof rejected")}
 return r,nil
}
func newLocalReceiverCeremonyCommand()*cobra.Command{
 return &cobra.Command{Use:"standby-receiver-ceremony-local",Hidden:true,Args:cobra.NoArgs,
 PersistentPreRunE:func(_ *cobra.Command,_ []string)error{return nil},
 RunE:func(c *cobra.Command,_ []string)error{
  if os.Geteuid()==0||os.Getenv("SSH_ORIGINAL_COMMAND")!=""{return errors.New("dedicated local receiver identity required")}
  u,e:=user.LookupId(strconv.Itoa(os.Geteuid()));if e!=nil||u.Username!=standbyReceiverUser{return errors.New("dedicated receiver identity required")}
  // Never emit any account data to a terminal or a caller-selected file.
  stdin,e:=os.Stdin.Stat();if e!=nil||stdin.Mode()&os.ModeNamedPipe==0{return errors.New("local anonymous input pipe required")}
  stdout,e:=os.Stdout.Stat();if e!=nil||stdout.Mode()&os.ModeNamedPipe==0{return errors.New("local anonymous output pipe required")}
  raw,e:=io.ReadAll(io.LimitReader(c.InOrStdin(),sharedquota.MaxLocalReceiverCeremony+1));if e!=nil||len(raw)>sharedquota.MaxLocalReceiverCeremony{return errors.New("invalid local ceremony input")}
  var q sharedquota.LocalReceiverCeremonyRequest
  if sharedquota.Strict(raw,&q)!=nil{return errors.New("invalid local ceremony request")}
  r,e:=sharedquota.LocalReceiverCeremony(sharedquota.StandbyReceiverDirectory,q,time.Now());if e!=nil{return e}
  // Serialize first, so an oversized reply cannot leak a partial ledger.
  out,e:=json.Marshal(r);if e!=nil||len(out)>sharedquota.MaxLocalReceiverCeremony{return errors.New("local ceremony response exceeds limit")}
  n,e:=c.OutOrStdout().Write(out);if e!=nil{return e};if n!=len(out){return io.ErrShortWrite};return nil
 }}
}
func init(){rootCmd.AddCommand(newLocalReceiverCeremonyCommand())}
