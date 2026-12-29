package handlers

import (
 "bytes"
 "context"
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "net"
 "net/netip"
 "io"
 "os"
 "path/filepath"
 "regexp"
 "strings"
 "syscall"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/keys"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "github.com/msVPNco/rovunet-panel/internal/setup"
 "golang.org/x/sys/unix"
)

type nativeConfigInput struct{Domain,IP,Email string}
type nativeConfigReceipt struct{
 Version int
 Input nativeConfigInput
 Server,SecretDigest string
}
const nativeConfigReceiptFile=".federation-native-config.json"
const nativeConfigSecretFile="vless.secret"

var acmeContact=regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[a-zA-Z0-9.-]+$`)
type nativeDNSLookup func(context.Context,string)([]netip.Addr,error)

// PrepareNativeFederationConfig is intentionally configuration-only. The
// operator must own the domain and already have pointed its direct A/AAAA
// record at this VPS. This does not change DNS, issue certificates, install
// engines, open ports, start services or enroll a node.
func PrepareNativeFederationConfig(ctx context.Context,domain,ip,email string)error{
 return prepareNativeConfig(ctx,config.DefaultConfigDir,nativeConfigInput{domain,ip,email},func(ctx context.Context,host string)([]netip.Addr,error){return net.DefaultResolver.LookupNetIP(ctx,"ip",host)})
}

// VerifyNativeFederationConfig never creates anything, even when the target
// disappears concurrently. It is the retry path for an existing directory.
func VerifyNativeFederationConfig(ctx context.Context,domain,ip,email string)error{
 in,e:=nativeInput(ctx,nativeConfigInput{domain,ip,email},func(ctx context.Context,host string)([]netip.Addr,error){return net.DefaultResolver.LookupNetIP(ctx,"ip",host)})
 if e!=nil{return e}
 return verifyExistingNativeConfig(config.DefaultConfigDir,in)
}

func nativeInput(ctx context.Context,in nativeConfigInput,lookup nativeDNSLookup)(nativeConfigInput,error){
 in.Domain=setup.NormalizeDomain(in.Domain)
 if len(in.Domain)>253||net.ParseIP(in.Domain)!=nil||setup.ValidateBaseDomain(in.Domain)!=nil{
  return nativeConfigInput{},errors.New("a valid owner-controlled DNS hostname is required for public TLS")
 }
 ip,e:=netip.ParseAddr(in.IP);if e!=nil{return nativeConfigInput{},errors.New("valid VPS IP is required")}
 ip=ip.Unmap()
 if !ip.IsGlobalUnicast()||ip.IsPrivate()||ip.Zone()!=""||netip.MustParsePrefix("100.64.0.0/10").Contains(ip){return nativeConfigInput{},errors.New("public VPS IP required for this direct DNS/TLS profile")}
 in.IP=ip.String()
 if len(in.Email)>254||!acmeContact.MatchString(in.Email)||setup.ValidateBaseDomain(strings.ToLower(strings.Split(in.Email,"@")[1]))!=nil{
  return nativeConfigInput{},errors.New("explicit valid ACME contact email required")
 }
 if lookup==nil{return nativeConfigInput{},errors.New("DNS lookup unavailable")}
 dnsCtx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 addresses,e:=lookup(dnsCtx,in.Domain)
 if e!=nil||len(addresses)==0{return nativeConfigInput{},errors.New("hostname DNS not yet verified")}
 for _,a:=range addresses{if a.Unmap()!=ip{return nativeConfigInput{},errors.New("all A/AAAA answers must point to the selected VPS; DNS changes require owner action")}}
 return in,nil
}

func nativeConfigFor(dir string,r nativeConfigReceipt,secret []byte)*config.Config{
 cfg:=config.Default()
 cfg.ServerID=r.Server
 cfg.PublicAddress=r.Input.IP
 cfg.Tunnels=[]config.TunnelConfig{
  {Tag:"naive",Transport:config.TransportNaive,Backend:config.BackendSOCKS,Domain:r.Input.Domain,Enabled:true,Naive:&config.NaiveConfig{Email:r.Input.Email,DecoyURL:"https://www.wikipedia.org",Port:443}},
  {Tag:"vless",Transport:config.TransportVLESS,Backend:config.BackendDirect,Domain:r.Input.Domain,Enabled:true,VLESS:&config.VLESSConfig{Port:2053,Path:keys.VLESSDefaultPath(secret,r.Input.Domain),SecretFile:filepath.Join(dir,nativeConfigSecretFile),Front:"naive"}},
 }
 return cfg
}
func nativeConfigBytes(cfg *config.Config)([]byte,error){
 if e:=cfg.ValidateImported();e!=nil{return nil,e}
 raw,e:=json.MarshalIndent(cfg,"","  ");if e!=nil{return nil,e}
 return append(raw,'\n'),nil
}

func nativeSafeLineage(dir string)error{
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir{return errors.New("absolute canonical native configuration path required")}
 for p:=dir;;p=filepath.Dir(p){
  st,e:=os.Lstat(p);if e!=nil{return e}
  own,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||!st.IsDir()||(own.Uid!=0&&own.Uid!=uint32(os.Geteuid()))||
   st.Mode().Perm()&0022!=0&&!(own.Uid==0&&st.Mode()&os.ModeSticky!=0){return errors.New("unsafe native configuration directory lineage")}
  if filepath.Dir(p)==p{break}
 }
 return nil
}
func nativePrivateFile(path string,limit int64)([]byte,error){
 // The lineage is checked separately; never follow even a final symlink.
 fd,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return nil,e};defer fd.Close()
 st,e:=fd.Stat();if e!=nil{return nil,e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()>limit{return nil,errors.New("invalid private native configuration state")}
 raw:=make([]byte,st.Size())
 if _,e=io.ReadFull(fd,raw);e!=nil{return nil,e}
 var extra [1]byte
 if n,e:=fd.Read(extra[:]);n!=0||e!=io.EOF{return nil,errors.New("native configuration state changed during read")}
 return raw,nil
}
func nativeSecretDigest(raw []byte)string{b:=sha256.Sum256(raw);return hex.EncodeToString(b[:])}

func verifyExistingNativeConfig(dir string,in nativeConfigInput)error{
 if e:=nativeSafeLineage(dir);e!=nil{return e}
 raw,e:=nativePrivateFile(filepath.Join(dir,nativeConfigReceiptFile),4096);if e!=nil{return errors.New("existing configuration has no valid dedicated bootstrap receipt; no changes made")}
 var r nativeConfigReceipt
 if json.Unmarshal(raw,&r)!=nil||r.Version!=1||r.Input!=in||!federation.ID(r.Server){return errors.New("dedicated native configuration receipt mismatch")}
 encoded,e:=nativePrivateFile(filepath.Join(dir,nativeConfigSecretFile),128)
 if e!=nil||nativeSecretDigest(encoded)!=r.SecretDigest{return errors.New("dedicated native secret is missing or changed; no replacement")}
 secret,e:=hex.DecodeString(strings.TrimSpace(string(encoded)));if e!=nil||len(secret)!=keys.VLESSSecretSize{return errors.New("invalid dedicated native secret")}
 expected:=nativeConfigFor(dir,r,secret)
 plain,e:=nativeConfigBytes(expected);if e!=nil{return e}
 b:=config.CanonicalFederationPool(filepath.Join(dir,"config.json"),r.Server)
 expected.Tunnels[1].VLESS.FederationPool=&b
 bound,e:=nativeConfigBytes(expected);if e!=nil{return e}
 actual,e:=nativePrivateFile(filepath.Join(dir,"config.json"),1<<20)
 if e!=nil||(!bytes.Equal(actual,plain)&&!bytes.Equal(actual,bound)){return errors.New("existing native configuration has changed; do not overwrite or reset accounts")}
 return nil
}

// Publish both config and private identity in one no-replace directory rename.
// There is never a window with a published new config and missing new secret.
// Incomplete staging is private and is never adopted as a real installation.
func prepareNativeConfig(ctx context.Context,dir string,in nativeConfigInput,lookup nativeDNSLookup)error{
 in,e:=nativeInput(ctx,in,lookup);if e!=nil{return e}
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir{return errors.New("absolute canonical native configuration path required")}
 parent:=filepath.Dir(dir)
 if e=nativeSafeLineage(parent);e!=nil{return e}
 if _,e=os.Lstat(dir);e==nil{return verifyExistingNativeConfig(dir,in)}else if !os.IsNotExist(e){return e}
 stage,e:=os.MkdirTemp(parent,".rovunet-native-");if e!=nil{return e}
 defer os.RemoveAll(stage)
 secret:=make([]byte,keys.VLESSSecretSize);if _,e=rand.Read(secret);e!=nil{return e}
 encoded:=[]byte(hex.EncodeToString(secret)+"\n")
 receipt:=nativeConfigReceipt{Version:1,Input:in,Server:config.NewID(),SecretDigest:nativeSecretDigest(encoded)}
 cfg:=nativeConfigFor(dir,receipt,secret)
 raw,e:=nativeConfigBytes(cfg);if e!=nil{return e}
 record,e:=json.Marshal(receipt);if e!=nil{return e}
 for _,file:=range []struct{name string;body []byte}{{nativeConfigSecretFile,encoded},{"config.json",raw},{nativeConfigReceiptFile,record},{"config.json.write.lock",nil}}{
  if e=safefile.Write(filepath.Join(stage,file.name),file.body,0600);e!=nil{return e}
 }
 if e=safefile.SyncDir(stage);e!=nil{return e}
 if e=ctx.Err();e!=nil{return e}
 if e=unix.Renameat2(unix.AT_FDCWD,stage,unix.AT_FDCWD,dir,unix.RENAME_NOREPLACE);e!=nil{return e}
 if e=safefile.SyncDir(parent);e!=nil{return e}
 return verifyExistingNativeConfig(dir,in)
}
