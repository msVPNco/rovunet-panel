package vpsbootstrap

import (
 "bytes"
 "crypto/sha256"
 "debug/elf"
 _ "embed"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "os"
 "strings"
 "syscall"
 "time"
)

//go:embed native_candidate.py
var nativeCandidateScript string

const maxNativeCandidateBytes=128<<20
type nativeCandidate struct {
 raw []byte
 digest,arch string
}

// Local bytes are read once and independently checked before any SSH
// authentication. The caller must obtain the hash from a trusted source,
// not calculate it from untrusted bytes and call that authentication.
func loadNativeCandidate(path,digest string)(nativeCandidate,error){
 var zero nativeCandidate
 if !validCandidateHash(digest)||path==""{return zero,errors.New("candidate file and independently trusted SHA-256 required")}
 file,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return zero,errors.New("cannot open candidate file")};defer file.Close()
 st,e:=file.Stat();if e!=nil||!st.Mode().IsRegular()||st.Size()<64||st.Size()>maxNativeCandidateBytes{return zero,errors.New("candidate must be a bounded regular ELF file")}
 raw,e:=io.ReadAll(io.LimitReader(file,maxNativeCandidateBytes+1));if e!=nil||int64(len(raw))!=st.Size(){return zero,errors.New("candidate file read failed or changed")}
 sum:=sha256.Sum256(raw);if hex.EncodeToString(sum[:])!=digest{return zero,errors.New("local candidate SHA-256 differs; no SSH attempted")}
 bin,e:=elf.NewFile(bytes.NewReader(raw));if e!=nil{return zero,errors.New("invalid candidate ELF")};defer bin.Close()
 if bin.Class!=elf.ELFCLASS64||bin.Data!=elf.ELFDATA2LSB||(bin.Type!=elf.ET_EXEC&&bin.Type!=elf.ET_DYN)||(bin.OSABI!=elf.ELFOSABI_NONE&&bin.OSABI!=elf.ELFOSABI_LINUX){return zero,errors.New("unsupported candidate ELF")}
 var arch string
 switch bin.Machine{case elf.EM_X86_64:arch="amd64";case elf.EM_AARCH64:arch="arm64";default:return zero,errors.New("unsupported candidate architecture")}
 return nativeCandidate{raw:raw,digest:digest,arch:arch},nil
}

// Only fixed embedded Python plus locally validated digest/size/arch reach
// the command string. The candidate itself travels as binary stdin.
func nativeCandidateCommand(mode string,c nativeCandidate)string{
 quoted:="'"+strings.ReplaceAll(nativeCandidateScript,"'","'\\''")+"'"
 return fmt.Sprintf("env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root python3 -c %s %s %s %d %s",quoted,mode,c.digest,len(c.raw),c.arch)
}
func deliverNativeCandidate(run candidateCommand,c nativeCandidate,remoteArch string)error{
 if run==nil||!validCandidateHash(c.digest)||len(c.raw)<64||len(c.raw)>maxNativeCandidateBytes||c.arch!=remoteArch||(c.arch!="amd64"&&c.arch!="arm64"){return errors.New("candidate architecture differs from VPS or candidate unavailable")}
 raw,e:=run(nativeCandidateCommand("inspect",c),nil,64)
 if e!=nil{return errors.New("VPS candidate state is not eligible; existing installation retained")}
 switch string(raw){
 case "installed\n":return nil
 case "staged\n","renamed\n":
  raw,e=run(nativeCandidateCommand("publish",c),nil,64)
 case "missing\n":
  raw,e=run(nativeCandidateCommand("upload",c),c.raw,64)
 default:return errors.New("unknown candidate installation state")
 }
 if e!=nil||string(raw)!="installed\n"{return errors.New("candidate transfer or verified publication failed; no enrollment; retry the identical candidate")}
 return nil
}
func nativeCandidateTimeout(command string)time.Duration{
 if strings.HasPrefix(command,"env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root python3 -c "){return 6*time.Minute}
 return nativeCommandTimeout(command)
}
