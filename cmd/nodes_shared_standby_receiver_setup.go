//go:build linux

package cmd

import (
 "bytes"
 "crypto/ed25519"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "os/user"
 "path/filepath"
 "strconv"
 "syscall"

 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
 "golang.org/x/crypto/ssh"
 "golang.org/x/sys/unix"
)

const standbyReceiverUser="rovunet-standby"
const standbyAuthorizedKeysPath="/etc/ssh/rovunet-standby-authorized_keys"

func standbyPublicSSHKey(raw string)(ssh.PublicKey,error){
 b,e:=base64.StdEncoding.Strict().DecodeString(raw);if e!=nil{return nil,errors.New("invalid public transport key")}
 k,e:=ssh.ParsePublicKey(b);if e!=nil||k.Type()!=ssh.KeyAlgoED25519||!bytes.Equal(b,k.Marshal()){return nil,errors.New("canonical Ed25519 SSH public key required")}
 return k,nil
}

func newStandbyReceiverSetupCommand()*cobra.Command{
 var controller,transport,confirm string
 c:=&cobra.Command{Use:"standby-receiver-setup-preview",Hidden:true,Args:cobra.NoArgs,
 PersistentPreRunE:func(_ *cobra.Command,_ []string)error{return nil},
 RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="create-dedicated-receiver"||os.Getenv("SSH_ORIGINAL_COMMAND")!=""||os.Geteuid()==0{return errors.New("local dedicated receiver account and explicit confirmation required")}
  u,e:=user.LookupId(strconv.Itoa(os.Geteuid()));if e!=nil||u.Username!=standbyReceiverUser{return errors.New("dedicated receiver account required")}
  pub,e:=base64.StdEncoding.Strict().DecodeString(controller);if e!=nil||len(pub)!=ed25519.PublicKeySize{return errors.New("valid pinned public controller key required")}
  sshKey,e:=standbyPublicSSHKey(transport);if e!=nil{return e}
  if _,e=os.Lstat(sharedquota.StandbyReceiverDirectory);e!=nil{return errors.New("owner must provision private receiver directory first")}
  if e=secureDirectory(sharedquota.StandbyReceiverDirectory);e!=nil{return e}
  pins,e:=sharedquota.ProvisionStandbyReceiver(sharedquota.StandbyReceiverDirectory,ed25519.PublicKey(pub),sshKey);if e!=nil{return e}
  return json.NewEncoder(c.OutOrStdout()).Encode(pins)
 }}
 c.Flags().StringVar(&controller,"controller-key","","Independent public controller Ed25519 key (Base64)")
 c.Flags().StringVar(&transport,"transport-key","","Independent public SSH key (Base64 wire format)")
 c.Flags().StringVar(&confirm,"confirm","","Explicit local setup confirmation")
 return c
}

// Install only the canonical single-key file in the administrator-owned SSH
// configuration directory. Never append to general authorized_keys, replace
// other keys, create accounts, edit sshd_config or restart sshd.
func installStandbyRestrictedKey(key ssh.PublicKey)error{
 if os.Geteuid()!=0{return errors.New("root required to install dedicated public SSH key")}
 line,e:=sharedquota.StandbyAuthorizedKeyLine(key);if e!=nil{return e}
 return installDedicatedReceiverKey(standbyAuthorizedKeysPath,line)
}
func installDedicatedReceiverKey(name,line string)error{
 if os.Geteuid()!=0{return errors.New("root required to install dedicated public SSH key")}
 dir:=filepath.Dir(name)
 resolved,e:=filepath.EvalSymlinks(dir);if e!=nil||resolved!=dir{return errors.New("unsafe SSH configuration directory")}
 for path:=dir;path!="/";path=filepath.Dir(path){
  st,x:=os.Lstat(path);if x!=nil{return x}
  owner,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||owner.Uid!=0||!st.IsDir()||st.Mode().Perm()&0022!=0{return errors.New("SSH configuration directory must be administrator controlled")}
 }
 f,e:=os.OpenFile(name,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0)
 if e==nil{
  defer f.Close()
  st,x:=f.Stat();if x!=nil{return x};owner,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||owner.Uid!=0||owner.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0644||st.Size()!=int64(len(line)){return errors.New("foreign dedicated authorized_keys file")}
  old,x:=io.ReadAll(io.LimitReader(f,4097));if x!=nil||!bytes.Equal(old,[]byte(line)){return errors.New("different dedicated SSH key already installed")}
  if e=f.Sync();e!=nil{return e};return candidateSyncDir(dir)
 }
 if !os.IsNotExist(e){return e}
 temp,e:=os.CreateTemp(dir,".rovunet-standby-key-");if e!=nil{return e}
 path:=temp.Name();defer os.Remove(path);defer temp.Close()
 if e=temp.Chmod(0644);e!=nil{return e}
 if n,x:=temp.WriteString(line);x!=nil||n!=len(line){return errors.New("dedicated authorized_keys write failed")}
 if e=temp.Sync();e!=nil{return e}
 if e=temp.Close();e!=nil{return e}
 if e=unix.Renameat2(unix.AT_FDCWD,path,unix.AT_FDCWD,name,unix.RENAME_NOREPLACE);e!=nil{return e}
 return candidateSyncDir(dir)
}

func newStandbyReceiverAuthorizeCommand()*cobra.Command{
 var transport,confirm string
 c:=&cobra.Command{Use:"standby-receiver-authorize-preview",Hidden:true,Args:cobra.NoArgs,
 PersistentPreRunE:func(_ *cobra.Command,_ []string)error{return nil},
 RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="install-dedicated-ssh-key"||os.Getenv("SSH_ORIGINAL_COMMAND")!=""||os.Geteuid()!=0{return errors.New("explicit local administrator confirmation required")}
  u,e:=user.Lookup(standbyReceiverUser);if e!=nil||u.Uid=="0"{return errors.New("dedicated non-root account required")}
  key,e:=standbyPublicSSHKey(transport);if e!=nil{return e}
  if e=installStandbyRestrictedKey(key);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Restricted public key installed; owner must verify dedicated sshd Match policy before use.")
  return nil
 }}
 c.Flags().StringVar(&transport,"transport-key","","Dedicated SSH public key (Base64 wire format)")
 c.Flags().StringVar(&confirm,"confirm","","Explicit local key installation confirmation")
 return c
}
func init(){rootCmd.AddCommand(newStandbyReceiverSetupCommand(),newStandbyReceiverAuthorizeCommand())}
