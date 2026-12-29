package binary

import (
 "encoding/json"
 "encoding/hex"
 "errors"
 "os"
 "path/filepath"
 "runtime"
 "strings"
 "syscall"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "golang.org/x/sys/unix"
)

// The dedicated bootstrap does not adopt or replace an existing runtime,
// even if an unrelated installation has the same file name. The prepared
// journal identifies the inode of the exact reviewed staged executable.
type dedicatedNaiveReceipt struct{
 Version int
 Server,Asset,Digest,Stage,Phase string
 Size int64
 Device,Inode uint64
}

func EnsureDedicatedNaiveRuntime(server string)error{
 a,_,e:=transportAsset("caddy-naive",runtime.GOOS,runtime.GOARCH);if e!=nil{return e}
 dest:=filepath.Join(config.DefaultBinDir,"caddy-naive")
 receipt:=filepath.Join(config.DefaultConfigDir,".federation-native-engine.json")
 if e=installDedicatedPinned(dest,receipt,server,a,func(dir string)(string,error){return stageTransport("caddy-naive",dir)},RecordOwnedFile);e!=nil{return e}
 owned,e:=ReadInstalledOwnership();if e!=nil{return e}
 if owned.Files[dest]!=a.SHA256{return errors.New("committed dedicated runtime ownership receipt mismatch")}
 return nil
}

// Caller holds the node bootstrap lock; only approved, root-owned directories
// are eligible. No directory creation or unknown binary deletion occurs here.
func engineSafeLineage(dir string)error{
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir{return errors.New("invalid runtime directory")}
 for p:=dir;;p=filepath.Dir(p){
  st,e:=os.Lstat(p);if e!=nil{return e}
  own,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||!st.IsDir()||(own.Uid!=0&&own.Uid!=uint32(os.Geteuid()))||
   st.Mode().Perm()&0022!=0&&!(own.Uid==0&&st.Mode()&os.ModeSticky!=0){return errors.New("unsafe runtime directory lineage")}
  if filepath.Dir(p)==p{break}
 }
 return nil
}
func engineFileIdentity(path string)(uint64,uint64,error){
 st,e:=os.Lstat(path);if e!=nil{return 0,0,e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||!st.Mode().IsRegular()||st.Mode().Perm()!=0755||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1{return 0,0,errors.New("runtime must be private-owner controlled executable")}
 return uint64(own.Dev),uint64(own.Ino),nil
}
func engineReceipt(path string)(dedicatedNaiveReceipt,error){
 var r dedicatedNaiveReceipt
 st,e:=os.Lstat(path);if e!=nil{return r,e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1||st.Size()>4096{return r,errors.New("unsafe runtime receipt")}
 raw,e:=os.ReadFile(path);if e!=nil{return r,e}
 if json.Unmarshal(raw,&r)!=nil{return r,errors.New("invalid runtime receipt")}
 return r,nil
}
func writeEngineReceipt(path string,r dedicatedNaiveReceipt)error{
 raw,e:=json.Marshal(r);if e!=nil{return e}
 return safefile.Write(path,raw,0600)
}
func installDedicatedPinned(dest,receipt,server string,a pinnedTransport,stage func(string)(string,error),record func(string)error)error{
 serverBytes,se:=hex.DecodeString(server)
 if se!=nil||len(serverBytes)!=16||hex.EncodeToString(serverBytes)!=server||a.Size<=0||!digestPattern.MatchString(a.SHA256)||stage==nil||record==nil{return errors.New("invalid dedicated runtime identity")}
 if e:=engineSafeLineage(filepath.Dir(dest));e!=nil{return e}
 if e:=engineSafeLineage(filepath.Dir(receipt));e!=nil{return e}
 r,e:=engineReceipt(receipt)
 if os.IsNotExist(e){
  if _,e=os.Lstat(dest);!os.IsNotExist(e){return errors.New("existing runtime has no dedicated installation receipt; retained as is")}
  tmp,e:=stage(filepath.Dir(dest));if e!=nil{return e}
  // Only a stage in this destination filesystem, with the reviewed
  // byte length, hash and ELF architecture, may enter the journal.
  if filepath.Dir(tmp)!=filepath.Dir(dest)||!strings.HasPrefix(filepath.Base(tmp),".rovunet-transport-"){return errors.New("unexpected runtime staging path")}
  cleanup:=true
  defer func(){if cleanup{_ = os.Remove(tmp)}}()
  dev,ino,e:=engineFileIdentity(tmp);if e!=nil{return e}
  if e=verifyFile(tmp,a.Size,a.SHA256,runtime.GOARCH,true);e!=nil{return e}
  fd,e:=os.Open(tmp);if e!=nil{return e};e=fd.Sync();ce:=fd.Close();if e!=nil{return e};if ce!=nil{return ce}
  if e=safefile.SyncDir(filepath.Dir(dest));e!=nil{return e}
  r=dedicatedNaiveReceipt{Version:1,Server:server,Asset:a.Name,Digest:a.SHA256,Size:a.Size,Stage:filepath.Base(tmp),Phase:"prepared",Device:dev,Inode:ino}
  // Retain the staged inode if the receipt write's final durability
  // acknowledgement is lost. No ambiguous failure discards prepared bytes.
  cleanup=false
  if e=writeEngineReceipt(receipt,r);e!=nil{return e}
 }else if e!=nil{return e}
 if r.Version!=1||r.Server!=server||r.Asset!=a.Name||r.Digest!=a.SHA256||r.Size!=a.Size||r.Inode==0||
  filepath.Base(r.Stage)!=r.Stage||!strings.HasPrefix(r.Stage,".rovunet-transport-")||(r.Phase!="prepared"&&r.Phase!="committed"){
  return errors.New("dedicated runtime receipt mismatch")
 }
 verifyExact:=func(path string)error{
  dev,ino,e:=engineFileIdentity(path);if e!=nil{return e}
  if dev!=r.Device||ino!=r.Inode{return errors.New("runtime inode differs from verified staged executable")}
  return verifyFile(path,a.Size,a.SHA256,runtime.GOARCH,true)
 }
 if _,e=os.Lstat(dest);os.IsNotExist(e){
  if r.Phase!="prepared"{return errors.New("committed runtime missing; recover rather than reinstall")}
  tmp:=filepath.Join(filepath.Dir(dest),r.Stage)
  if e=verifyExact(tmp);e!=nil{return e}
  if e=unix.Renameat2(unix.AT_FDCWD,tmp,unix.AT_FDCWD,dest,unix.RENAME_NOREPLACE);e!=nil{return e}
  if e=safefile.SyncDir(filepath.Dir(dest));e!=nil{return e}
 }else if e!=nil{return e}
 if e=verifyExact(dest);e!=nil{return e}
 if r.Phase=="committed"{return nil}
 if e=record(dest);e!=nil{return e}
 r.Phase="committed"
 return writeEngineReceipt(receipt,r)
}

// Used by the isolated real-engine fixture before execution. The embedded
// catalog, not the downloaded file or caller, supplies the expected digest.
func VerifyDedicatedNaiveRuntimeFile(path string)error{
 a,_,e:=transportAsset("caddy-naive",runtime.GOOS,runtime.GOARCH);if e!=nil{return e}
 if _,_,e=engineFileIdentity(path);e!=nil{return e}
 return verifyFile(path,a.Size,a.SHA256,runtime.GOARCH,true)
}
