package vpsbootstrap

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/base64"
 "encoding/hex"
 "errors"
 "net"
 "strings"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/federation"
 "golang.org/x/crypto/ssh"
)

type CompatibleNode struct {
 ID string
 PublicKey ed25519.PublicKey
}
type NodeProof func(CompatibleNode,func([]byte)([]byte,error))error
type ManagementKey func(ssh.PublicKey)(ssh.PublicKey,error)

// Candidate hash must come from an independently trusted build/manifest.
// This path does not download, replace or sign any binary.
const candidateDigestCommand = `set -eu; export PATH=/usr/bin:/bin LC_ALL=C; for p in /usr /usr/local /usr/local/bin; do test -d "$p"; test ! -L "$p"; test "$(stat -c '%u:%a' "$p")" = 0:755; done; p=/usr/local/bin/rovunet; test -f "$p"; test ! -L "$p"; test "$(stat -c '%u:%a:%h' "$p")" = 0:755:1; sha256sum "$p" | cut -d ' ' -f1`
const candidateReadyCommand = "/usr/local/bin/rovunet nodes ready-local"
const candidateAgentCommand = "/usr/local/bin/rovunet nodes agent"
type candidateCommand func(string,[]byte,int)([]byte,error)

func validCandidateHash(digest string)bool{
 b,e:=hex.DecodeString(digest)
 return e==nil&&len(b)==32&&hex.EncodeToString(b)==digest
}

func parseCompatibleNode(b []byte)(CompatibleNode,error){
 var zero CompatibleNode
 parts:=strings.Split(strings.TrimSuffix(string(b),"\n")," ")
 if len(parts)!=4||parts[0]!="node_id:"||parts[2]!="public_key:"||!federation.ID(parts[1]){return zero,errors.New("invalid candidate node identity")}
 key,e:=base64.StdEncoding.DecodeString(parts[3])
 if e!=nil||len(key)!=ed25519.PublicKeySize||base64.StdEncoding.EncodeToString(key)!=parts[3]{return zero,errors.New("invalid candidate signing key")}
 return CompatibleNode{ID:parts[1],PublicKey:ed25519.PublicKey(key)},nil
}

type candidateOutput struct{ bytes.Buffer; limit int }
func (b *candidateOutput)Write(p []byte)(int,error){
 if len(p)>b.limit-b.Len(){return 0,errors.New("candidate output exceeds limit")}
 return b.Buffer.Write(p)
}
func candidateSession(client *ssh.Client,raw net.Conn,command string,input []byte,limit int)([]byte,error){
 return candidateSessionTimeout(client,raw,command,input,limit,25*time.Second)
}
func candidateSessionTimeout(client *ssh.Client,raw net.Conn,command string,input []byte,limit int,timeout time.Duration)([]byte,error){
 _=raw.SetDeadline(time.Now().Add(timeout))
 session,e:=client.NewSession();if e!=nil{return nil,errors.New("candidate SSH session unavailable")}
 defer session.Close()
 session.Stdin=bytes.NewReader(input)
 out:=&candidateOutput{limit:limit};session.Stdout=out
 if e=session.Run(command);e!=nil{return nil,errors.New("candidate check or command refused")}
 return out.Bytes(),nil
}

// PrepareCompatibleNode is deliberately narrower than a fresh VPS installer.
// It targets an explicitly selected, already configured dedicated candidate.
// A host pin, expected digest and readiness proof precede restricted SSH key
// installation; the caller must still reconnect key-only and gate enrollment.
func PrepareCompatibleNode(ctx context.Context,ip,digest string,controller ed25519.PublicKey,confirm ConfirmHost,password Password,prove NodeProof,management ManagementKey)(CompatibleNode,error){
 addr,e:=endpoint(ip);if e!=nil{return CompatibleNode{},e}
 if !validCandidateHash(digest)||len(controller)!=ed25519.PublicKeySize||prove==nil||management==nil{return CompatibleNode{},errors.New("trusted candidate digest and onboarding callbacks required")}
 var result CompatibleNode
 e=withVerifiedClientPinned(ctx,addr,confirm,password,3*time.Minute,func(client *ssh.Client,raw net.Conn,host ssh.PublicKey)error{
  run:=func(command string,input []byte,limit int)([]byte,error){return candidateSession(client,raw,command,input,limit)}
  var err error
  result,err=prepareCompatible(run,digest,controller,prove,func()(ssh.PublicKey,error){return management(host)},func(key ssh.PublicKey)error{_,e:=installManagementKey(client,raw,key);return e})
  return err
 })
 return result,e
}

func prepareCompatible(run candidateCommand,digest string,controller ed25519.PublicKey,prove NodeProof,management func()(ssh.PublicKey,error),install func(ssh.PublicKey)error)(CompatibleNode,error){
 var zero CompatibleNode
 if !validCandidateHash(digest)||len(controller)!=ed25519.PublicKeySize||run==nil||prove==nil||management==nil||install==nil{return zero,errors.New("invalid candidate enrollment input")}
 raw,e:=run(candidateDigestCommand,nil,128)
 if e!=nil||string(raw)!=digest+"\n"{return zero,errors.New("installed candidate digest differs or is untrusted")}
 raw,e=run(candidateReadyCommand,nil,64)
 if e!=nil||string(raw)!="ready\n"{return zero,errors.New("candidate is not a dedicated ready strict-quota node")}
 // Only the canonical public key appears in the fixed command, never any
 // password, private seed, hostname or user-provided shell syntax.
 raw,e=run("/usr/local/bin/rovunet nodes node-init --controller-key "+base64.StdEncoding.EncodeToString(controller),nil,512)
 if e!=nil{return zero,errors.New("candidate node identity initialization refused")}
 node,e:=parseCompatibleNode(raw);if e!=nil{return zero,e}
 if e=prove(node,func(raw []byte)([]byte,error){
  if len(raw)>16384{return nil,errors.New("readiness request too large")}
  return run(candidateAgentCommand,raw,16384)
 });e!=nil{return zero,errors.New("candidate signed readiness not proven")}
 key,e:=management();if e!=nil{return zero,e}
 if e=install(key);e!=nil{return zero,e}
 return node,nil
}
