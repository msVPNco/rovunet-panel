package coreinstall

import (
 "bytes"
 "compress/gzip"
 "crypto/sha256"
 "encoding/hex"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "runtime"
 "syscall"

 "github.com/msVPNco/rovunet-panel/internal/safefile"
)

// Deliberately separate from signed panel runtime updates. The preview
// runtime is explicitly imported by the administrator from the pinned asset.
const trustRuntimeDir = "/var/lib/rovunet-trusttunnel"
const trustArchive = "mihomo-v1.19.35.gz"
type trustPin struct { Size int64; SHA string }
var trustPins = map[string]trustPin{
 "amd64":{22782307,"9380a643f794c115f4ac25ee6a78267e88992290222dea2b3e3523ae5e622ccb"},
 "arm64":{20698645,"c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94"},
}
func privateRuntimeFile(path string, limit int64) ([]byte,error) {
 f,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return nil,e};defer f.Close()
 st,e:=f.Stat();if e!=nil{return nil,e}
 owner,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||owner.Uid!=0||!st.Mode().IsRegular()||st.Mode().Perm()&0077!=0||st.Size()>limit{return nil,fmt.Errorf("unsafe private runtime file")}
 b,e:=io.ReadAll(io.LimitReader(f,limit+1));if int64(len(b))>limit{return nil,fmt.Errorf("runtime too large")};return b,e
}
func trustDir() error {
 if os.Geteuid()!=0{return fmt.Errorf("TrustTunnel runtime administration requires root")}
 if e:=os.MkdirAll(trustRuntimeDir,0700);e!=nil{return e}
 st,e:=os.Lstat(trustRuntimeDir);if e!=nil{return e}
 owner,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||owner.Uid!=0||!st.IsDir()||st.Mode().Perm()&0077!=0{return fmt.Errorf("unsafe TrustTunnel runtime directory")}
 resolved,e:=filepath.EvalSymlinks(trustRuntimeDir);if e!=nil||resolved!=trustRuntimeDir{return fmt.Errorf("symlinked TrustTunnel runtime directory")}
 return nil
}
func trustDecode(archive []byte) ([]byte,error) {
 pin,ok:=trustPins[runtime.GOARCH];h:=sha256.Sum256(archive)
 if !ok||int64(len(archive))!=pin.Size||hex.EncodeToString(h[:])!=pin.SHA{return nil,fmt.Errorf("TrustTunnel pinned archive digest mismatch")}
 r,e:=gzip.NewReader(bytes.NewReader(archive));if e!=nil{return nil,e};defer r.Close()
 const max=128<<20
 output,e:=io.ReadAll(io.LimitReader(r,max+1));if e!=nil||len(output)>max{return nil,fmt.Errorf("invalid pinned runtime archive")}
 return output,nil
}
func verifyTrustRuntime(path string) error {
 if e:=trustDir();e!=nil{return e}
 archive,e:=privateRuntimeFile(filepath.Join(trustRuntimeDir,trustArchive),32<<20);if e!=nil{return fmt.Errorf("import pinned runtime first: %w",e)}
 want,e:=trustDecode(archive);if e!=nil{return e}
 have,e:=privateRuntimeFile(path,128<<20);if e!=nil{return e}
 if sha256.Sum256(have)!=sha256.Sum256(want){return fmt.Errorf("TrustTunnel executable digest mismatch")}
 return nil
}
func InstallTrustRuntime(source string) error {
 if e:=trustDir();e!=nil{return e}
 f,e:=os.OpenFile(source,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return e};defer f.Close()
 st,e:=f.Stat();if e!=nil{return e};if !st.Mode().IsRegular()||st.Size()>32<<20{return fmt.Errorf("invalid runtime source")}
 archive,e:=io.ReadAll(io.LimitReader(f,32<<20+1));if e!=nil{return e}
 executable,e:=trustDecode(archive);if e!=nil{return e}
 target:=supplementalPath("mihomo"); saved:=filepath.Join(trustRuntimeDir,trustArchive)
 // Never overwrite an existing installation or repair a changed executable silently.
 if _,e=os.Lstat(target);e==nil{return verifyTrustRuntime(target)}else if !os.IsNotExist(e){return e}
 if _,e=os.Lstat(saved);e==nil{
  old,e:=privateRuntimeFile(saved,32<<20);if e!=nil||!bytes.Equal(old,archive){return fmt.Errorf("existing runtime archive differs")}
 }else if os.IsNotExist(e){if e=safefile.Write(saved,archive,0600);e!=nil{return e}}else{return e}
 if e=safefile.Write(target,executable,0700);e!=nil{return e}
 return verifyTrustRuntime(target)
}
