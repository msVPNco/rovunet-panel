package vpsbootstrap

import (
 "context"
 "crypto/ed25519"
 "errors"
 "net"
 "net/netip"
 "regexp"
 "strings"
 "time"

 "golang.org/x/crypto/ssh"
)

// NativeBootstrapRequest explicitly authorizes only this domain and direct
// address. The owner must configure DNS independently. This is not a DNS API
// and doesn't claim IP-only support for TLS-hostname protocols.
type NativeBootstrapRequest struct {
 IP, Domain, ACMEEmail string
}

var nativeDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var nativeEmailLocal = regexp.MustCompile(`^[A-Za-z0-9._%+-]+$`)

func nativeHostname(raw string)bool{
 if len(raw)==0||len(raw)>253||net.ParseIP(raw)!=nil||!strings.Contains(raw,"."){return false}
 for _,label:=range strings.Split(raw,"."){if !nativeDNSLabel.MatchString(label){return false}}
 return true
}

func (r NativeBootstrapRequest) canonical()(NativeBootstrapRequest,error){
 ip,e:=netip.ParseAddr(strings.TrimSpace(r.IP));if e!=nil{return NativeBootstrapRequest{},errors.New("valid VPS IP required")}
 ip=ip.Unmap()
 if !ip.IsGlobalUnicast()||ip.IsPrivate()||ip.Zone()!=""||netip.MustParsePrefix("100.64.0.0/10").Contains(ip){return NativeBootstrapRequest{},errors.New("public VPS IP required for this direct DNS/TLS profile")}
 r.IP=ip.String()
 r.Domain=strings.ToLower(strings.TrimSpace(r.Domain))
 if !nativeHostname(r.Domain){return NativeBootstrapRequest{},errors.New("explicit owner-controlled DNS hostname required")}
 r.ACMEEmail=strings.TrimSpace(r.ACMEEmail)
 parts:=strings.Split(r.ACMEEmail,"@")
 if len(r.ACMEEmail)>254||len(parts)!=2||len(parts[0])>64||!nativeEmailLocal.MatchString(parts[0])||!nativeHostname(strings.ToLower(parts[1])){
  return NativeBootstrapRequest{},errors.New("explicit owner-authorized ACME email required")
 }
 return r,nil
}

const nativePoolCommand="/usr/local/bin/rovunet nodes prepare-empty-pool"
const nativeEngineCommand="/usr/local/bin/rovunet nodes prepare-native-engine"
const nativeStartCommand="/usr/local/bin/rovunet nodes start-native-services"
const nativeWaitReadyCommand="/usr/local/bin/rovunet nodes ready-local --wait-seconds 120"

func nativeConfigCommand(r NativeBootstrapRequest)string{
 // canonical() admits only DNS/IP/email characters and never quote,
 // whitespace or shell metacharacters. Single quotes are a second guard.
 return "/usr/local/bin/rovunet nodes prepare-native-config --domain '"+r.Domain+"' --ip '"+r.IP+"' --acme-email '"+r.ACMEEmail+"'"
}

func nativeCommandTimeout(command string)time.Duration{
 switch command {
 case nativeEngineCommand:return 6*time.Minute
 case nativeStartCommand:return 3*time.Minute
 case nativeWaitReadyCommand:return 145*time.Second
 case nativePoolCommand:return 45*time.Second
 default:return 25*time.Second
 }
}

// PrepareNativeCompatibleNode orchestrates configuration and startup through
// one verified password session, starting with an independently trusted,
// already-installed candidate. It never uploads/replaces a binary and
// doesn't use the older signed v2.2.4 artifact as a compatible candidate.
// The caller still MUST reconnect key-only and gate ledger enrollment.
func PrepareNativeCompatibleNode(ctx context.Context,r NativeBootstrapRequest,digest string,controller ed25519.PublicKey,confirm ConfirmHost,password Password,prove NodeProof,management ManagementKey)(CompatibleNode,error){
 return prepareNativeCandidateNode(ctx,r,digest,"",controller,confirm,password,prove,management)
}

// PrepareNativeCompatibleNodeWithCandidate adds no-replace upload of the
// exact independently trusted local preview artifact before configuration.
// This is an explicit development/onboarding path, not production signing.
func PrepareNativeCompatibleNodeWithCandidate(ctx context.Context,r NativeBootstrapRequest,digest,path string,controller ed25519.PublicKey,confirm ConfirmHost,password Password,prove NodeProof,management ManagementKey)(CompatibleNode,error){
 if path==""{return CompatibleNode{},errors.New("candidate file is required")}
 return prepareNativeCandidateNode(ctx,r,digest,path,controller,confirm,password,prove,management)
}
func prepareNativeCandidateNode(ctx context.Context,r NativeBootstrapRequest,digest,path string,controller ed25519.PublicKey,confirm ConfirmHost,password Password,prove NodeProof,management ManagementKey)(CompatibleNode,error){
 r,e:=r.canonical();if e!=nil{return CompatibleNode{},e}
 if !validCandidateHash(digest)||len(controller)!=ed25519.PublicKeySize||prove==nil||management==nil{return CompatibleNode{},errors.New("trusted candidate digest and onboarding callbacks required")}
 addr,e:=endpoint(r.IP);if e!=nil{return CompatibleNode{},e}
 var candidate nativeCandidate
 timeout:=13*time.Minute
 if path!=""{
  candidate,e=loadNativeCandidate(path,digest);if e!=nil{return CompatibleNode{},e}
  timeout=19*time.Minute
 }
 var result CompatibleNode
 e=withVerifiedClientPinned(ctx,addr,confirm,password,timeout,func(client *ssh.Client,raw net.Conn,host ssh.PublicKey)error{
  p,e:=probeClient(client,raw);if e!=nil{return e}
  if !p.Systemd||!p.Tools||(p.Fresh&&path==""){return errors.New("trusted candidate, supported Linux systemd and prerequisites required; no configuration changed")}
  run:=func(command string,input []byte,limit int)([]byte,error){
   return candidateSessionTimeout(client,raw,command,input,limit,nativeCandidateTimeout(command))
  }
  if path!=""{if e=deliverNativeCandidate(run,candidate,p.Architecture);e!=nil{return e}}
  var err error
  result,err=prepareNativeCompatible(run,r,digest,controller,prove,func()(ssh.PublicKey,error){return management(host)},func(key ssh.PublicKey)error{_,e:=installManagementKey(client,raw,key);return e})
  return err
 })
 return result,e
}

func prepareNativeCompatible(run candidateCommand,r NativeBootstrapRequest,digest string,controller ed25519.PublicKey,prove NodeProof,management func()(ssh.PublicKey,error),install func(ssh.PublicKey)error)(CompatibleNode,error){
 var zero CompatibleNode
 r,e:=r.canonical();if e!=nil{return zero,e}
 if !validCandidateHash(digest)||len(controller)!=ed25519.PublicKeySize||run==nil||prove==nil||management==nil||install==nil{return zero,errors.New("invalid native candidate enrollment input")}
 raw,e:=run(candidateDigestCommand,nil,128)
 if e!=nil||string(raw)!=digest+"\n"{return zero,errors.New("installed candidate digest differs or is untrusted; no configuration changed")}
 for _,stage:=range []struct{
  cmd,description string
  accepted []string
 }{
  {nativeConfigCommand(r),"configuration or authorized DNS",[]string{"dedicated native configuration prepared; quota binding, engine, services and verified TLS still required\n","dedicated native configuration verified; no changes made\n"}},
  {nativePoolCommand,"empty strict pool",[]string{"dedicated finite quota pool bound; regenerate native service before enrollment\n"}},
  {nativeEngineCommand,"reviewed native runtime",[]string{"reviewed naive runtime prepared; services and TLS not started\n"}},
  {nativeStartCommand,"dedicated unit activation",[]string{"dedicated native services active; public TLS readiness still required before enrollment\n"}},
  {nativeWaitReadyCommand,"trusted TLS and native service readiness",[]string{"ready\n"}},
 }{
  out,e:=run(stage.cmd,nil,1024)
  ok:=false
  if e==nil{for _,want:=range stage.accepted{if string(out)==want{ok=true;break}}}
  if !ok{return zero,errors.New("native onboarding blocked at "+stage.description+"; no new membership committed; inspect the dedicated VPS and retry with identical inputs")}
 }
 // Recheck the digest and readiness, then prove node identity and install a
 // restricted key. The ordinary flow remains the single proof implementation.
 return prepareCompatible(run,digest,controller,prove,management,install)
}
