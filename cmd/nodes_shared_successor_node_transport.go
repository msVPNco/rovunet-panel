//go:build linux

package cmd

import (
 "bytes"
 "crypto/ed25519"
 "encoding/base64"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
 "golang.org/x/crypto/ssh"
)

const successorNodeAuthorizedKeysPath = "/etc/ssh/rovunet-successor-node-authorized_keys"

func newSharedNodeAgentCommand(successor bool)*cobra.Command{
 name:="agent";if successor{name="standby-successor-agent"}
 return &cobra.Command{Use:name,Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if successor&&os.Getenv("SSH_ORIGINAL_COMMAND")!=sharedquota.SuccessorNodeCommand{return errors.New("successor agent requires its fixed SSH command")}
  // Check frame capability before taking locks, reading secrets or touching
  // any node state. The old key cannot forward a successor operation.
  raw,e:=io.ReadAll(io.LimitReader(c.InOrStdin(),sharedquota.MaxWire+1));if e!=nil{return e}
  if len(raw)==0||len(raw)>sharedquota.MaxWire||sharedquota.IsSuccessorNodeFrame(raw)!=successor{return errors.New("node frame does not match SSH capability")}
  unlock,e:=lockDirectoryContext(c.Context(),nodeRoot);if e!=nil{return e};defer unlock()
  cfg,e:=config.Load();if e!=nil{return e}
  pub,e:=privateRead(filepath.Join(nodeRoot,"controller.pub"),ed25519.PublicKeySize);if e!=nil{return e}
  key,e:=readSeed(filepath.Join(nodeRoot,"node.key"));if e!=nil{return e}
  reply,e:=executeSharedNodeAgent(nodeRoot,cfg.ServerID,ed25519.PublicKey(pub),key,raw,handlers.FederatedNode{Cfg:cfg},func()error{
   return (handlers.FederatedNode{Cfg:cfg}).CheckReadiness(c.Context(),cfg.ServerID)
  },time.Now());if e!=nil{return e}
  _,e=c.OutOrStdout().Write(reply);return e
 }}
}

func distinctNodeTransport(key ssh.PublicKey,pubs ...ed25519.PublicKey)error{
 if key==nil||key.Type()!=ssh.KeyAlgoED25519{return errors.New("valid dedicated node transport key required")}
 seen:=map[string]bool{string(key.Marshal()):true}
 for _,pub:=range pubs{
  if len(pub)!=ed25519.PublicKeySize{return errors.New("invalid node application pin")}
  sk,e:=ssh.NewPublicKey(pub);if e!=nil||seen[string(sk.Marshal())]{return errors.New("node transport and application keys must be distinct")}
  seen[string(sk.Marshal())]=true
 }
 return nil
}

// The default legacy root file, if present, must not already authorize this
// same key with any options. Non-default sshd policies remain the owner's
// responsibility. Never write or remove any existing general root key.
func rejectExistingNodeTransport(path string,key ssh.PublicKey)error{
 if _,e:=os.Lstat(path);os.IsNotExist(e){return nil}else if e!=nil{return e}
 raw,e:=identityPrivateRead(path);if e!=nil{return e}
 for _,line:=range bytes.Split(raw,[]byte("\n")){
  line=bytes.TrimSpace(line)
  if len(line)==0||line[0]=='#'{continue}
  pub,_,_,_,x:=ssh.ParseAuthorizedKey(line)
  if x!=nil{return errors.New("cannot establish independence from legacy SSH authorization")}
  if bytes.Equal(pub.Marshal(),key.Marshal()){return errors.New("successor key already authorized by legacy root file")}
 }
 return nil
}

// Only the fixed administrator-owned single-key file is installed. No login
// policy, password, general authorized_keys, service or ledger is modified.
func newNodeSuccessorTransportAuthorizeCommand()*cobra.Command{
 var node,transport,candidate,confirm string
 c:=&cobra.Command{Use:"standby-node-transport-authorize-preview",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="install-dedicated-successor-node-key"||os.Geteuid()!=0||os.Getenv("SSH_ORIGINAL_COMMAND")!=""||!federation.ID(node){return errors.New("explicit local node administrator confirmation required")}
  key,e:=standbyPublicSSHKey(transport);if e!=nil{return e}
  next,e:=base64.StdEncoding.Strict().DecodeString(candidate);if e!=nil||len(next)!=ed25519.PublicKeySize{return errors.New("valid independent candidate public key required")}
  unlock,e:=lockDirectoryContext(c.Context(),nodeRoot);if e!=nil{return e};defer unlock()
  cfg,e:=config.Load();if e!=nil||cfg.ServerID!=node{return errors.New("local node identity mismatch")}
  old,e:=privateRead(filepath.Join(nodeRoot,"controller.pub"),ed25519.PublicKeySize);if e!=nil{return e}
  nodeKey,e:=readSeed(filepath.Join(nodeRoot,"node.key"));if e!=nil{return e}
  if e=distinctNodeTransport(key,ed25519.PublicKey(old),nodeKey.Public().(ed25519.PublicKey),ed25519.PublicKey(next));e!=nil{return e}
  if e=rejectExistingNodeTransport("/root/.ssh/authorized_keys",key);e!=nil{return e}
  line,e:=sharedquota.SuccessorNodeAuthorizedKeyLine(key);if e!=nil{return e}
  if e=installDedicatedReceiverKey(successorNodeAuthorizedKeysPath,line);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Restricted successor node key installed. Owner must verify dedicated AuthorizedKeysFile policy; node authority unchanged.")
  return nil
 }}
 c.Flags().StringVar(&node,"node","","Exact local node ID")
 c.Flags().StringVar(&transport,"transport-key","","Independent public SSH key (Base64 wire format)")
 c.Flags().StringVar(&candidate,"candidate-key","","Independently verified candidate Ed25519 public key (Base64)")
 c.Flags().StringVar(&confirm,"confirm","","Explicit local node authorization")
 return c
}
