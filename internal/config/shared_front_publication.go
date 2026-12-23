package config

import (
 "bytes"
 "crypto/sha256"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "syscall"

 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "golang.org/x/sys/unix"
)

// Private filesystem transaction only. The caller must independently validate
// the rendered Caddyfile, fence front writers and prove the exact service/TLS
// after restart before finishing. This does not start or configure services.
const sharedFrontFileLimit = 16 << 20
const sharedFrontJournalLimit = 96 << 20

var ErrSharedFrontPending = errors.New("shared subscription front publication pending; recover before changing configuration")

type sharedFrontJournal struct {
 Version int
 ConfigPath, FrontPath, Tag string
 OldConfig, NewConfig, OldFront, NewFront []byte
 LegacySamples []string
}

func sharedFrontJournalPath(path string) string { return path+".shared-front.pending" }

func SharedFrontPublicationPending(path string) bool {
 _,e:=os.Lstat(sharedFrontJournalPath(path))
 return !os.IsNotExist(e)
}

// All state accesses use the existing config writer lock. Do not retain it
// over systemctl or a TLS handshake (the service pre-start hook loads config).
func withSharedFrontLock(path string,work func()error)error{
 if e:=sharedFrontSafeParent(path);e!=nil{return e}
 f,e:=os.OpenFile(path+".write.lock",os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0600)
 if e!=nil{return errors.New("shared front writer lock unavailable")};defer f.Close()
 st,e:=f.Stat();if e!=nil{return e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0600{return errors.New("unsafe shared front writer lock")}
 if e=syscall.Flock(int(f.Fd()),syscall.LOCK_EX);e!=nil{return e}
 defer syscall.Flock(int(f.Fd()),syscall.LOCK_UN)
 return work()
}
func sharedFrontSafeParent(path string)error{
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path{return errors.New("canonical absolute shared front path required")}
 parent:=filepath.Dir(path)
 real,e:=filepath.EvalSymlinks(parent);if e!=nil||real!=parent{return errors.New("unsafe shared front parent path")}
 st,e:=os.Lstat(parent);if e!=nil{return e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||!st.IsDir()||st.Mode().Perm()&0022!=0{return errors.New("unsafe shared front parent directory")}
 return nil
}
func readSharedFrontPrivate(path string,limit int64)([]byte,error){
 if e:=sharedFrontSafeParent(path);e!=nil{return nil,e}
 f,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return nil,e};defer f.Close()
 st,e:=f.Stat();if e!=nil{return nil,e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()<=0||st.Size()>limit{return nil,errors.New("unsafe shared front private file")}
 b,e:=io.ReadAll(io.LimitReader(f,limit+1));if e!=nil||int64(len(b))!=st.Size(){return nil,errors.New("shared front private file changed")}
 return b,nil
}
func sharedFrontConfigBytes(old []byte,tag string)([]byte,error){
 if ValidateTagName(tag)!=nil{return nil,errors.New("invalid shared front tag")}
 var cfg Config
 if json.Unmarshal(old,&cfg)!=nil||cfg.SharedSubscriptionFront!=""||cfg.SubscriptionV2||cfg.Warp.Enabled||cfg.ValidateImported()!=nil||cfg.ValidateSubscriptionTokens()!=nil{
  return nil,errors.New("invalid or incompatible prior shared front configuration")
 }
 cfg.SharedSubscriptionFront=tag
 if cfg.Validate()!=nil{return nil,errors.New("shared front must be the existing first authority")}
 // Preserve unknown JSON fields as well as credentials and account metadata.
 // Only the explicit routing opt-in is changed; rollback uses exact old bytes.
 fields:=map[string]json.RawMessage{}
 keys:=map[string]bool{}
 d:=json.NewDecoder(bytes.NewReader(old))
 tok,e:=d.Token();if e!=nil||tok!=json.Delim('{'){return nil,errors.New("invalid shared front config object")}
 for d.More(){
  tok,e=d.Token();key,ok:=tok.(string)
  if e!=nil||!ok{return nil,errors.New("invalid shared front config key")}
  fold:=strings.ToLower(key)
  if keys[fold]||(fold=="shared_subscription_front"&&key!=fold){return nil,errors.New("duplicate or noncanonical shared front config key")}
  keys[fold]=true
  var value json.RawMessage
  if e=d.Decode(&value);e!=nil{return nil,errors.New("invalid shared front config value")}
  fields[key]=value
 }
 if tok,e=d.Token();e!=nil||tok!=json.Delim('}')||d.Decode(new(any))!=io.EOF{return nil,errors.New("invalid shared front config object")}
 v,_:=json.Marshal(tag);fields["shared_subscription_front"]=v
 next,e:=json.MarshalIndent(fields,"","  ");if e!=nil{return nil,e}
 return append(next,'\n'),nil
}
func publishSharedFrontJournal(path string,j sharedFrontJournal)error{
 raw,e:=json.Marshal(j);if e!=nil{return e}
 if len(raw)>sharedFrontJournalLimit{return errors.New("shared front journal too large")}
 f,e:=os.CreateTemp(filepath.Dir(path),".shared-front-journal-");if e!=nil{return e}
 defer os.Remove(f.Name());defer f.Close()
 if e=f.Chmod(0600);e!=nil{return e}
 if _,e=f.Write(raw);e!=nil{return e};if e=f.Sync();e!=nil{return e};if e=f.Close();e!=nil{return e}
 if e=unix.Renameat2(unix.AT_FDCWD,f.Name(),unix.AT_FDCWD,path,unix.RENAME_NOREPLACE);e!=nil{return e}
 return safefile.SyncDir(filepath.Dir(path))
}
// Prepare records both exact versions before changing either active file.
// The current Config must have been loaded before the candidate was rendered.
// A production caller must hold LockSharedFrontOperation from preflight through
// runtime confirmation and Finish (also across recovery of a pending journal).
func PrepareSharedFrontPublication(cfg *Config,frontPath,tag string,oldFront,newFront []byte,samples ...string)error{
 if cfg==nil||len(oldFront)==0||len(newFront)==0||len(oldFront)>sharedFrontFileLimit||len(newFront)>sharedFrontFileLimit||bytes.Equal(oldFront,newFront){return errors.New("invalid shared front candidate")}
 path:=cfg.Path()
 if path==frontPath||filepath.Base(frontPath)!="Caddyfile"{return errors.New("invalid shared front file path")}
 digest,e:=cfg.WithSnapshotDigest();if e!=nil{return e}
 return withSharedFrontLock(path,func()error{
  if LegacyPartitionPending(path){return ErrLegacyPartitionPending}
  if SharedFrontPublicationPending(path){return ErrSharedFrontPending}
  if _,e:=os.Lstat(path+".carry.pending");!os.IsNotExist(e){return ErrCoordinatedRecovery}
  old,e:=readSharedFrontPrivate(path,sharedFrontFileLimit);if e!=nil{return e}
  if sha256.Sum256(old)!=digest{return ErrConcurrentChange}
  front,e:=readSharedFrontPrivate(frontPath,sharedFrontFileLimit);if e!=nil{return e}
  if !bytes.Equal(front,oldFront){return ErrConcurrentChange}
  next,e:=sharedFrontConfigBytes(old,tag);if e!=nil{return e}
  if len(next)>sharedFrontFileLimit{return errors.New("shared front config too large")}
  if e=validateSharedFrontSamples(old,samples);e!=nil{return e}
  return publishSharedFrontJournal(sharedFrontJournalPath(path),sharedFrontJournal{1,path,frontPath,tag,old,next,front,newFront,samples})
 })
}
func loadSharedFrontJournal(path,frontPath,tag string)(sharedFrontJournal,error){
 var j sharedFrontJournal
 raw,e:=readSharedFrontPrivate(sharedFrontJournalPath(path),sharedFrontJournalLimit);if e!=nil{return j,e}
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 if d.Decode(&j)!=nil||d.Decode(new(any))!=io.EOF||j.Version!=1||j.ConfigPath!=path||j.FrontPath!=frontPath||j.Tag!=tag||path==frontPath||filepath.Base(frontPath)!="Caddyfile"{return j,errors.New("shared front journal identity invalid")}
 for _,b:=range [][]byte{j.OldConfig,j.NewConfig,j.OldFront,j.NewFront}{if len(b)==0||len(b)>sharedFrontFileLimit{return j,errors.New("shared front journal content invalid")}}
 next,e:=sharedFrontConfigBytes(j.OldConfig,tag)
 if e!=nil||!bytes.Equal(next,j.NewConfig)||bytes.Equal(j.OldFront,j.NewFront){return j,errors.New("shared front journal consistency invalid")}
 if e=validateSharedFrontSamples(j.OldConfig,j.LegacySamples);e!=nil{return j,e}
 return j,nil
}
// The only valid pairs are old/old, old-config/new-front, and new/new.
// Both forward and rollback order preserve this invariant at each rename.
// A third version or impossible pair is never overwritten.
func sharedFrontState(j sharedFrontJournal)(cfgNew,frontNew bool,e error){
 c,e:=readSharedFrontPrivate(j.ConfigPath,sharedFrontFileLimit);if e!=nil{return false,false,e}
 f,e:=readSharedFrontPrivate(j.FrontPath,sharedFrontFileLimit);if e!=nil{return false,false,e}
 cfgNew=bytes.Equal(c,j.NewConfig);frontNew=bytes.Equal(f,j.NewFront)
 if (!cfgNew&&!bytes.Equal(c,j.OldConfig))||(!frontNew&&!bytes.Equal(f,j.OldFront))||(cfgNew&&!frontNew){return false,false,ErrConcurrentChange}
 return cfgNew,frontNew,nil
}

// Apply is replayable after interruption. On any failure the journal stays
// private and intact. It never replaces a foreign config or Caddyfile.
func ApplySharedFrontPublication(path,frontPath,tag string,activate bool)error{
 return withSharedFrontLock(path,func()error{
  j,e:=loadSharedFrontJournal(path,frontPath,tag);if e!=nil{return e}
  c,f,e:=sharedFrontState(j);if e!=nil{return e}
  if activate{
   if _,e=os.Lstat(path+".carry.pending");!os.IsNotExist(e){return ErrCoordinatedRecovery}
   if !f{if e=safefile.Write(frontPath,j.NewFront,0600);e!=nil{return e}}
   if !c{if e=safefile.Write(path,j.NewConfig,0600);e!=nil{return e}}
  }else{
   if c{if e=safefile.Write(path,j.OldConfig,0600);e!=nil{return e}}
   if f{if e=safefile.Write(frontPath,j.OldFront,0600);e!=nil{return e}}
  }
  if e=safefile.SyncDir(filepath.Dir(frontPath));e!=nil{return e}
  return safefile.SyncDir(filepath.Dir(path))
 })
}
// Finish is deliberately separate from Apply: only after the caller has
// verified actual runtime should it retire the journal. Both files must still
// equal the requested exact final version.
func FinishSharedFrontPublication(path,frontPath,tag string,activated bool)error{
 return withSharedFrontLock(path,func()error{
  j,e:=loadSharedFrontJournal(path,frontPath,tag);if e!=nil{return e}
  c,f,e:=sharedFrontState(j);if e!=nil{return e}
  if c!=activated||f!=activated{return errors.New("shared front final pair not confirmed")}
  if e=safefile.SyncDir(filepath.Dir(frontPath));e!=nil{return e}
  if e=safefile.SyncDir(filepath.Dir(path));e!=nil{return e}
  if e=os.Remove(sharedFrontJournalPath(path));e!=nil{return e}
  return safefile.SyncDir(filepath.Dir(path))
 })
}

// Samples are exact existing legacy resource names, not arbitrary paths.
// Legacy accounts already own these tokens in the private old config.
// Production activation records an explicit (possibly empty) list; nil is
// reserved for filesystem-only callers and is not a recoverable CLI plan.
func validateSharedFrontSamples(raw []byte,samples []string)error{
 if samples==nil{return nil}
 var cfg Config
 if json.Unmarshal(raw,&cfg)!=nil{return errors.New("invalid sample authority")}
 tokens:=map[string]bool{}
 for _,u:=range cfg.Users{if u.SubToken!=""{tokens[u.SubToken]=true}}
 for _,u:=range cfg.Archived{if u.SubToken!=""{tokens[u.SubToken]=true}}
 if len(samples)==0&&len(tokens)!=0{return errors.New("legacy subscription samples missing")}
 if len(samples)>5{return errors.New("too many legacy sample types")}
 seen:=map[string]bool{}
 for _,name:=range samples{
  if len(name)<=32||!ValidSubscriptionToken(name[:32])||name[:32]!=strings.ToLower(name[:32])||!tokens[name[:32]]{return errors.New("invalid legacy sample owner")}
  suffix:=name[32:]
  switch suffix{case ".json",".windows.json",".status.json",".windows.status.json",".trust.json":default:return errors.New("invalid legacy sample type")}
  if seen[suffix]{return errors.New("duplicate legacy sample type")};seen[suffix]=true
 }
 return nil
}
type SharedFrontRecoveryPlan struct{
 OldConfig *Config
 OldFront,NewFront []byte
 LegacySamples []string
}
// Inspect only the exact pending pair. Return private data to the local
// caller for generator and runtime verification, never to stdout or logs.
func InspectSharedFrontPublication(path,frontPath,tag string)(SharedFrontRecoveryPlan,error){
 var plan SharedFrontRecoveryPlan
 e:=withSharedFrontLock(path,func()error{
  j,e:=loadSharedFrontJournal(path,frontPath,tag);if e!=nil{return e}
  if _,_,e=sharedFrontState(j);e!=nil{return e}
  if j.LegacySamples==nil{return errors.New("pending journal has no CLI runtime baseline")}
  var cfg Config
  if e=json.Unmarshal(j.OldConfig,&cfg);e!=nil{return errors.New("invalid recovery authority")}
  plan=SharedFrontRecoveryPlan{&cfg,j.OldFront,j.NewFront,j.LegacySamples}
  return nil
 })
 return plan,e
}
