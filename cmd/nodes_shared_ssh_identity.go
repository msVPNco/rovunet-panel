package cmd

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "encoding/pem"
 "errors"
 "io"
 "net/netip"
 "os"
 "path/filepath"
 "strings"
 "syscall"

 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "golang.org/x/crypto/ssh"
 "golang.org/x/crypto/ssh/knownhosts"
 "golang.org/x/sys/unix"
)

type nodeSSHIdentity struct {
 Host string
 KeyPath string
 KnownHostsPath string
 PublicKey ssh.PublicKey
}

func identityPrivateRead(path string)([]byte,error){
 f,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0)
 if e!=nil{return nil,errors.New("cannot read private node identity")}
 defer f.Close()
 st,e:=f.Stat();if e!=nil{return nil,e}
 owner,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||owner.Uid!=uint32(os.Geteuid())||owner.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()>128*1024{return nil,errors.New("unsafe private node identity file")}
 raw,e:=io.ReadAll(io.LimitReader(f,128*1024+1))
 if e!=nil||len(raw)>128*1024{return nil,errors.New("invalid private node identity file")}
 return raw,nil
}

// persistNodeSSHIdentity is an internal building block. The caller must pass
// the exact key from a verified SSH handshake, never an unverified keyscan.
// It obtains the coordinator lock itself; callers must not hold that lock.
// A complete pair is published atomically before any remote key installation.
// A partial/missing member of an existing pair is refused, not regenerated.
func persistNodeSSHIdentity(ctx context.Context,dir,ip string,hostKey ssh.PublicKey)(nodeSSHIdentity,error){
 var zero nodeSSHIdentity
 addr,e:=netip.ParseAddr(strings.TrimSpace(ip))
 if e!=nil{return zero,errors.New("invalid pinned VPS identity")}
 addr=addr.Unmap()
 if addr.Zone()!=""||!addr.IsGlobalUnicast()||addr.IsLoopback()||addr.IsLinkLocalUnicast()||hostKey==nil{return zero,errors.New("invalid pinned VPS identity")}
 host:=addr.String()
 parsed,e:=ssh.ParsePublicKey(hostKey.Marshal());if e!=nil{return zero,errors.New("invalid SSH host key")}
 if _,cert:=parsed.(*ssh.Certificate);cert{return zero,errors.New("exact SSH host public key required")}
 pin:=[]byte(knownhosts.Line([]string{host},parsed)+"\n")
 release,e:=lockDirectoryContext(ctx,dir);if e!=nil{return zero,e};defer release()
 parent:=filepath.Join(dir,"ssh-identities")
 if e=os.Mkdir(parent,0700);e!=nil&&!os.IsExist(e){return zero,e}
 if e=secureDirectory(parent);e!=nil{return zero,e}
 if e=safefile.SyncDir(dir);e!=nil{return zero,e}
 sum:=sha256.Sum256([]byte(host))
 dst:=filepath.Join(parent,hex.EncodeToString(sum[:]))
 identity:=nodeSSHIdentity{Host:host,KeyPath:filepath.Join(dst,"id_ed25519"),KnownHostsPath:filepath.Join(dst,"known_hosts")}
 if _,e=os.Lstat(dst);os.IsNotExist(e){
  tmp,e:=os.MkdirTemp(parent,".pending-");if e!=nil{return zero,e};defer os.RemoveAll(tmp)
  _,key,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{return zero,e}
  block,e:=ssh.MarshalPrivateKey(key,"rovunet-node-management");if e!=nil{return zero,e}
  if e=privateCreate(filepath.Join(tmp,"id_ed25519"),pem.EncodeToMemory(block));e!=nil{return zero,e}
  if e=privateCreate(filepath.Join(tmp,"known_hosts"),pin);e!=nil{return zero,e}
  if e=safefile.SyncDir(tmp);e!=nil{return zero,e}
  // A concurrent/foreign directory cannot be silently replaced.
  if e=unix.Renameat2(unix.AT_FDCWD,tmp,unix.AT_FDCWD,dst,unix.RENAME_NOREPLACE);e!=nil{return zero,e}
  if e=safefile.SyncDir(parent);e!=nil{return zero,e}
 }else if e!=nil{return zero,e}
 if e=secureDirectory(dst);e!=nil{return zero,e}
 saved,e:=identityPrivateRead(identity.KnownHostsPath)
 if e!=nil||!bytes.Equal(saved,pin){return zero,errors.New("stored SSH host pin differs or is unavailable; automatic replacement refused")}
 raw,e:=identityPrivateRead(identity.KeyPath);if e!=nil{return zero,e}
 signer,e:=ssh.ParsePrivateKey(raw)
 if e!=nil||signer.PublicKey().Type()!=ssh.KeyAlgoED25519{return zero,errors.New("stored management SSH key invalid")}
 identity.PublicKey=signer.PublicKey()
 // A response lost after publishing the directory must become durable on retry.
 if e=safefile.SyncDir(parent);e!=nil{return zero,e}
 return identity,nil
}
