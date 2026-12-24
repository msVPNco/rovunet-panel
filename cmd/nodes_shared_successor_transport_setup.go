//go:build linux

package cmd

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/base64"
 "encoding/pem"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"

 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
 "golang.org/x/crypto/ssh"
)

const candidatePeerSealSuffix = ".seal"
const candidatePeerSealPurpose = "rovunet/candidate-peer-transport/v1"
type candidatePeerSeal struct {
 Purpose string `json:"purpose"`
 File string `json:"file"`
 Public []byte `json:"public_key"`
}

func candidatePeerName(node string,replica bool)(string,error){
 if replica&&node==""{return managerSuccessorTransportKey,nil}
 if !replica&&federation.ID(node){return managerSuccessorNodePrefix+node+".key",nil}
 return "",errors.New("select exactly one replica or enrolled node ID")
}
func validCandidatePeerName(name string)bool{
 if name==managerSuccessorTransportKey{return true}
 if !strings.HasPrefix(name,managerSuccessorNodePrefix)||!strings.HasSuffix(name,".key"){return false}
 return federation.ID(strings.TrimSuffix(strings.TrimPrefix(name,managerSuccessorNodePrefix),".key"))
}
func candidatePeerSealBytes(name string,pub ssh.PublicKey,key ed25519.PrivateKey)([]byte,error){
 if !validCandidatePeerName(name)||pub==nil||pub.Type()!=ssh.KeyAlgoED25519||len(key)!=ed25519.PrivateKeySize{return nil,errors.New("invalid candidate transport identity")}
 app,e:=ssh.NewPublicKey(key.Public());if e!=nil||bytes.Equal(app.Marshal(),pub.Marshal()){return nil,errors.New("application key cannot be a transport key")}
 return sharedquota.Sign(candidatePeerSeal{Purpose:candidatePeerSealPurpose,File:name,Public:pub.Marshal()},key)
}
func verifyCandidatePeerSeal(dir,name string,pub ssh.PublicKey,key ed25519.PrivateKey)error{
 expected,e:=candidatePeerSealBytes(name,pub,key);if e!=nil{return e}
 raw,e:=candidateRead(filepath.Join(dir,name+candidatePeerSealSuffix),4096)
 if e!=nil||!bytes.Equal(raw,expected){return errors.New("candidate transport seal absent or inconsistent")}
 return nil
}

// Generate each SSH key on the candidate, never on a remote node. The
// private file is fsynced/no-replace before its signed public seal and
// before any public output. An already sealed but missing identity cannot
// silently be regenerated.
func provisionCandidatePeer(ctx context.Context,dir,name string)(ssh.PublicKey,error){
 if !validCandidatePeerName(name){return nil,errors.New("invalid candidate transport role")}
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return nil,e};defer unlock()
 if e=candidateOnly(dir);e!=nil{return nil,e}
 key,e:=readSeed(filepath.Join(dir,managerSuccessorKey));if e!=nil{return nil,e}
 path:=filepath.Join(dir,name)
 raw,e:=candidateRead(path,128*1024)
 if os.IsNotExist(e){
  // A seal, plan or a progressed ceremony makes a missing key a hard
  // error, not permission to generate a different remote capability.
  for _,n:=range []string{name+candidatePeerSealSuffix,candidateCustodyName,candidateSealName,candidateCertName,candidateOutboxName,candidateBootstrapName,managerSuccessorProfileName,managerSuccessorJournalName}{
   if _,x:=os.Lstat(filepath.Join(dir,n));!os.IsNotExist(x){return nil,errors.New("candidate transport key missing beside staged state")}
  }
  _,priv,x:=ed25519.GenerateKey(rand.Reader);if x!=nil{return nil,x}
  block,x:=ssh.MarshalPrivateKey(priv,"rovunet-successor-transport");if x!=nil{return nil,x}
  raw=pem.EncodeToMemory(block)
  if e=candidatePut(dir,name,raw);e!=nil{return nil,e}
 }else if e!=nil{return nil,e}
 signer,e:=ssh.ParsePrivateKey(raw);if e!=nil{return nil,errors.New("invalid private candidate transport key")}
 pub:=signer.PublicKey()
 seal,e:=candidatePeerSealBytes(name,pub,key);if e!=nil{return nil,e}
 if _,x:=os.Lstat(filepath.Join(dir,name+candidatePeerSealSuffix));os.IsNotExist(x){
  for _,n:=range []string{candidateCustodyName,candidateSealName,candidateCertName,managerSuccessorProfileName}{
   if _,x=os.Lstat(filepath.Join(dir,n));!os.IsNotExist(x){return nil,errors.New("missing transport seal beside staged custody")}
  }
 }else if x!=nil{return nil,x}
 // Prevent cross-role reuse even before the complete custody plan exists.
 entries,e:=os.ReadDir(dir);if e!=nil{return nil,e}
 for _,entry:=range entries{
  other:=entry.Name();if other==name||!validCandidatePeerName(other){continue}
  b,x:=candidateRead(filepath.Join(dir,other),128*1024);if x!=nil{return nil,x}
  otherSigner,x:=ssh.ParsePrivateKey(b);if x!=nil||bytes.Equal(pub.Marshal(),otherSigner.PublicKey().Marshal()){return nil,errors.New("candidate transport keys must be distinct")}
 }
 if e=candidatePut(dir,name+candidatePeerSealSuffix,seal);e!=nil{return nil,e}
 return pub,nil
}
func newCandidateTransportCommand(dir *string)*cobra.Command{
 var node,confirm string
 var replica bool
 c:=&cobra.Command{Use:"standby-candidate-transport-preview",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="create-dedicated-transport"||os.Getenv("SSH_ORIGINAL_COMMAND")!=""{return errors.New("explicit local transport provisioning confirmation required")}
  name,e:=candidatePeerName(node,replica);if e!=nil{return e}
  pub,e:=provisionCandidatePeer(c.Context(),*dir,name);if e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),base64.StdEncoding.EncodeToString(pub.Marshal()))
  return nil
 }}
 c.Flags().StringVar(&node,"node","","Exact enrolled node ID")
 c.Flags().BoolVar(&replica,"replica",false,"Independent successor replica SSH key")
 c.Flags().StringVar(&confirm,"confirm","","Explicit local provisioning confirmation")
 return c
}
