package vpsbootstrap

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "net"
 "os"
 "path/filepath"
 "runtime"
 "strings"
 "testing"
 "time"

 "golang.org/x/crypto/ssh"
)

func nativeCandidateDigest(raw []byte)string{h:=sha256.Sum256(raw);return hex.EncodeToString(h[:])}

func TestNativeCandidateLocalTrustAndDeliverySequence(t *testing.T){
 exe,e:=os.Executable();if e!=nil{t.Fatal(e)}
 raw,e:=os.ReadFile(exe);if e!=nil{t.Fatal(e)}
 digest:=nativeCandidateDigest(raw)
 candidate,e:=loadNativeCandidate(exe,digest)
 if e!=nil||candidate.arch!=runtime.GOARCH||!bytes.Equal(candidate.raw,raw){t.Fatal("valid local candidate not accepted",e)}
 if _,e=loadNativeCandidate(exe,strings.Repeat("a",64));e==nil{t.Fatal("bad digest accepted")}
 invalid:=filepath.Join(t.TempDir(),"not-elf")
 fake:=bytes.Repeat([]byte{1},64)
 if e=os.WriteFile(invalid,fake,0600);e!=nil{t.Fatal(e)}
 if _,e=loadNativeCandidate(invalid,nativeCandidateDigest(fake));e==nil{t.Fatal("hash-only non-ELF accepted")}
 if e=os.Symlink(exe,invalid+".link");e!=nil{t.Fatal(e)}
 if _,e=loadNativeCandidate(invalid+".link",digest);e==nil{t.Fatal("symlink accepted")}
 for _,state:=range []string{"missing\n","staged\n","renamed\n","installed\n","foreign\n"}{
  calls:=0
  run:=func(command string,input []byte,limit int)([]byte,error){
   calls++
   if calls==1{
    if command!=nativeCandidateCommand("inspect",candidate)||len(input)!=0||limit!=64{t.Fatal("wrong inspection")}
    return []byte(state),nil
   }
   if state=="missing\n"{
    if command!=nativeCandidateCommand("upload",candidate)||!bytes.Equal(input,raw){t.Fatal("upload did not use independently checked bytes")}
   }else if command!=nativeCandidateCommand("publish",candidate)||len(input)!=0{t.Fatal("retry uploaded or replaced candidate")}
   return []byte("installed\n"),nil
  }
  e=deliverNativeCandidate(run,candidate,candidate.arch)
  want:=2;if state=="installed\n"||state=="foreign\n"{want=1}
  if calls!=want||(e!=nil)!=(state=="foreign\n"){t.Fatal("unexpected delivery decision",state,calls,e)}
 }
 if e=deliverNativeCandidate(func(string,[]byte,int)([]byte,error){t.Fatal("wrong architecture contacted VPS");return nil,nil},candidate,"wrong");e==nil{t.Fatal("architecture mismatch accepted")}
}

// Actual OpenSSH password authentication and binary stdin on a disconnected
// namespace. The installed bytes are never executed here.
func TestNativeCandidateActualSSHFixture(t *testing.T){
 path:=os.Getenv("ROVUNET_NATIVE_CANDIDATE_FIXTURE")
 if path==""{t.Skip("requires isolated OpenSSH upload fixture")}
 if os.Geteuid()!=0{t.Fatal("requires disposable root fixture")}
 raw,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 candidate,e:=loadNativeCandidate(path,nativeCandidateDigest(raw));if e!=nil{t.Fatal(e)}
 hostRaw,e:=os.ReadFile("/root/host.pub");if e!=nil{t.Fatal(e)}
 host,_,_,_,e:=ssh.ParseAuthorizedKey(hostRaw);if e!=nil{t.Fatal(e)}
 fingerprint:=ssh.FingerprintSHA256(host)
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Minute);defer cancel()
 address:="127.0.0.1:22224"
 const pass="rovunet-fixture-only-password"
 dest,journal:="/usr/local/bin/rovunet","/usr/local/bin/.rovunet-native-candidate.json"
 empty:=func(){t.Helper();for _,p:=range []string{dest,journal}{if _,e:=os.Lstat(p);!os.IsNotExist(e){t.Fatal("unexpected publication",p)}}}
 asked:=0
 e=withVerifiedClientPinned(ctx,address,func(string)(bool,error){return false,nil},func()(string,error){asked++;return pass,nil},time.Minute,func(*ssh.Client,net.Conn,ssh.PublicKey)error{return errors.New("unverified connection")})
 if e==nil||asked!=0{t.Fatal("bad host pin asked for password or succeeded")}
 e=withVerifiedClientPinned(ctx,address,func(actual string)(bool,error){return actual==fingerprint,nil},func()(string,error){asked++;return "incorrect-fixture-password",nil},time.Minute,func(*ssh.Client,net.Conn,ssh.PublicKey)error{return errors.New("bad password accepted")})
 if e==nil||asked!=1{t.Fatal("bad password handling",e,asked)}
 empty()
 asked=0
 e=withVerifiedClientPinned(ctx,address,func(actual string)(bool,error){return actual==fingerprint,nil},func()(string,error){asked++;return pass,nil},3*time.Minute,func(client *ssh.Client,conn net.Conn,key ssh.PublicKey)error{
  if !bytes.Equal(key.Marshal(),host.Marshal()){t.Fatal("wrong real host key")}
  p,e:=probeClient(client,conn);if e!=nil||!p.Ready()||p.Architecture!=candidate.arch{t.Fatal("isolated probe failed",p,e)}
  uploads:=0
  run:=func(command string,input []byte,limit int)([]byte,error){
   if len(input)!=0{uploads++}
   return candidateSessionTimeout(client,conn,command,input,limit,45*time.Second)
  }
  bad:=append([]byte(nil),candidate.raw...);bad[len(bad)-1]^=1
  if _,e=run(nativeCandidateCommand("upload",candidate),bad,64);e==nil{t.Fatal("remote digest mismatch accepted")}
  empty()
  if _,e=run(nativeCandidateCommand("upload",candidate),candidate.raw[:len(candidate.raw)-1],64);e==nil{t.Fatal("truncated SSH upload accepted")}
  empty()
  fake:=append([]byte(nil),candidate.raw...);fake[0]=0
  invalid:=nativeCandidate{raw:fake,digest:nativeCandidateDigest(fake),arch:candidate.arch}
  if _,e=run(nativeCandidateCommand("upload",invalid),fake,64);e==nil{t.Fatal("remote non-ELF accepted")}
  empty()
  if e=os.WriteFile(dest,[]byte("existing"),0755);e!=nil{t.Fatal(e)}
  if e=deliverNativeCandidate(run,candidate,p.Architecture);e==nil{t.Fatal("existing binary adopted")}
  old,e:=os.ReadFile(dest);if e!=nil||string(old)!="existing"{t.Fatal("foreign executable overwritten")}
  if e=os.Remove(dest);e!=nil{t.Fatal(e)}
  if e=os.Symlink("/root/host",dest);e!=nil{t.Fatal(e)}
  if e=deliverNativeCandidate(run,candidate,p.Architecture);e==nil{t.Fatal("binary symlink adopted")}
  if _,e=os.Readlink(dest);e!=nil{t.Fatal("foreign symlink changed")}
  if e=os.Remove(dest);e!=nil{t.Fatal(e)}
  if e=os.Mkdir("/var/lib/rovunet",0700);e!=nil{t.Fatal(e)}
  if e=deliverNativeCandidate(run,candidate,p.Architecture);e==nil{t.Fatal("existing panel state accepted")}
  if e=os.Remove("/var/lib/rovunet");e!=nil{t.Fatal(e)}
  empty()
  uploads=0
  if e=deliverNativeCandidate(run,candidate,p.Architecture);e!=nil{t.Fatal("real upload failed",e)}
  raw,e:=os.ReadFile(dest);if e!=nil||nativeCandidateDigest(raw)!=candidate.digest{t.Fatal("remote bytes differ")}
  before,e:=os.Stat(dest);if e!=nil{t.Fatal(e)}
  receipt,e:=os.ReadFile(journal);if e!=nil{t.Fatal(e)}
  if e=deliverNativeCandidate(run,candidate,p.Architecture);e!=nil||uploads!=1{t.Fatal("retry retransferred candidate",e,uploads)}
  again,e:=os.Stat(dest);if e!=nil||!os.SameFile(before,again){t.Fatal("retry replaced inode")}
  saved,e:=os.ReadFile(journal);if e!=nil||!bytes.Equal(saved,receipt){t.Fatal("committed receipt rewritten")}
  // Recover the exact prepared inode before rename, then after rename
  // before the committed receipt. No new upload or overwrite is allowed.
  var r map[string]any
  if e=json.Unmarshal(receipt,&r);e!=nil{t.Fatal(e)}
  r["phase"]="prepared"
  prepared,e:=json.Marshal(r);if e!=nil{t.Fatal(e)}
  stage:=filepath.Join(filepath.Dir(dest),r["stage"].(string))
  if e=os.Rename(dest,stage);e!=nil{t.Fatal(e)}
  if e=os.WriteFile(journal,prepared,0600);e!=nil{t.Fatal(e)}
  if e=deliverNativeCandidate(run,candidate,p.Architecture);e!=nil||uploads!=1{t.Fatal("staged recovery failed",e)}
  if e=os.WriteFile(journal,prepared,0600);e!=nil{t.Fatal(e)}
  if e=deliverNativeCandidate(run,candidate,p.Architecture);e!=nil||uploads!=1{t.Fatal("post-rename recovery failed",e)}
  again,e=os.Stat(dest);if e!=nil||!os.SameFile(before,again){t.Fatal("recovery replaced inode")}
  if e=os.Remove(dest);e!=nil{t.Fatal(e)}
  if e=deliverNativeCandidate(run,candidate,p.Architecture);e==nil||uploads!=1{t.Fatal("missing committed candidate recreated")}
  if _,e=os.Lstat(dest);!os.IsNotExist(e){t.Fatal("missing candidate modified")}
  return nil
 })
 if e!=nil||asked!=1{t.Fatal("verified SSH session failed or password replayed",e,asked)}
 t.Log("actual password-authenticated OpenSSH upload, remote SHA/ELF, no replacement, exact staged and renamed inode recovery, missing committed refusal")
}
