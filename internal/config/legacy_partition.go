package config

import (
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "golang.org/x/sys/unix"
)

// LegacyPartitionSpec binds the existing account and its exact old config.
// This is an internal forward-only transaction: the durable hold remains
// until a separate reviewed publisher proves runtime and combined feeds.
type LegacyPartitionSpec struct {
 Account, Period, User, Server, Store, Operation, BeforeSHA string
 TotalGB, LocalGB int64
}
type legacyPartitionJournal struct {
 Version int
 Path string
 Spec LegacyPartitionSpec
 AfterSHA string
}
var ErrLegacyPartitionPending = errors.New("legacy quota cutover pending; recover forward before independent management")

func legacyPartitionPath(path string)string{return path+".legacy-partition.pending"}
func LegacyPartitionPending(path string)bool{_,e:=os.Lstat(legacyPartitionPath(path));return !os.IsNotExist(e)}
func legacyHex(s string,n int)bool{b,e:=hex.DecodeString(s);return e==nil&&len(s)==2*n&&len(b)==n&&s==strings.ToLower(s)}
func (s LegacyPartitionSpec) valid()bool{
 return ValidateUsername(s.User)==nil&&legacyHex(s.Account,16)&&legacyHex(s.Period,16)&&legacyHex(s.Server,16)&&legacyHex(s.Store,16)&&legacyHex(s.Operation,16)&&legacyHex(s.BeforeSHA,32)&&s.TotalGB>1&&s.TotalGB<=1<<30&&s.LocalGB>0&&s.LocalGB<s.TotalGB
}
func legacyDigest(b []byte)string{h:=sha256.Sum256(b);return hex.EncodeToString(h[:])}
func readLegacyPartition(path string)(legacyPartitionJournal,error){
 var j legacyPartitionJournal
 raw,e:=readSharedFrontPrivate(legacyPartitionPath(path),64<<10);if e!=nil{return j,e}
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 if d.Decode(&j)!=nil||d.Decode(new(any))!=io.EOF||j.Version!=1||j.Path!=path||!j.Spec.valid()||!legacyHex(j.AfterSHA,32)||j.AfterSHA==j.Spec.BeforeSHA{return j,ErrLegacyPartitionPending}
 return j,nil
}
// The native admission gate checks this after acquiring its shared entry lock.
// An unreadable/foreign marker is fail-closed, rather than reopening traffic.
func LegacyPartitionOnHold(path,user string)bool{
 if !LegacyPartitionPending(path){return false}
 j,e:=readLegacyPartition(path);return e!=nil||j.Spec.User==user
}
func publishLegacyPartition(path string,j legacyPartitionJournal)error{
 raw,e:=json.Marshal(j);if e!=nil{return e}
 f,e:=os.CreateTemp(filepath.Dir(path),".legacy-partition-");if e!=nil{return e}
 defer os.Remove(f.Name());defer f.Close()
 if e=f.Chmod(0600);e!=nil{return e};if _,e=f.Write(raw);e!=nil{return e};if e=f.Sync();e!=nil{return e};if e=f.Close();e!=nil{return e}
 if e=unix.Renameat2(unix.AT_FDCWD,f.Name(),unix.AT_FDCWD,legacyPartitionPath(path),unix.RENAME_NOREPLACE);e!=nil{return e}
 return safefile.SyncDir(filepath.Dir(path))
}
// Preserve unknown config/user fields and reject duplicate keys (including
// case-folded aliases) rather than silently accepting ambiguous identities.
func legacyObject(raw []byte)(map[string]json.RawMessage,error){
 d:=json.NewDecoder(bytes.NewReader(raw));t,e:=d.Token();if e!=nil||t!=json.Delim('{'){return nil,ErrLegacyPartitionPending}
 fields:=map[string]json.RawMessage{};seen:=map[string]bool{}
 for d.More(){
  t,e=d.Token();k,ok:=t.(string);if e!=nil||!ok||seen[strings.ToLower(k)]{return nil,ErrLegacyPartitionPending};seen[strings.ToLower(k)]=true
  var v json.RawMessage;if e=d.Decode(&v);e!=nil{return nil,e};fields[k]=v
 }
 if t,e=d.Token();e!=nil||t!=json.Delim('}')||d.Decode(new(any))!=io.EOF{return nil,ErrLegacyPartitionPending}
 return fields,nil
}
func legacyPartitionBytes(raw []byte,s LegacyPartitionSpec)([]byte,error){
 if !s.valid()||legacyDigest(raw)!=s.BeforeSHA{return nil,ErrConcurrentChange}
 fields,e:=legacyObject(raw);if e!=nil{return nil,e}
 var cfg Config
 if json.Unmarshal(raw,&cfg)!=nil||cfg.ServerID!=s.Server||cfg.RecoverySealed||cfg.SubscriptionV2||cfg.Warp.Enabled{return nil,ErrLegacyPartitionPending}
 var users []json.RawMessage
 if json.Unmarshal(fields["users"],&users)!=nil{return nil,ErrLegacyPartitionPending}
 found:=false
 for i,rawUser:=range users{
  f,e:=legacyObject(rawUser);if e!=nil{return nil,e}
  var u UserConfig;if json.Unmarshal(rawUser,&u)!=nil{return nil,ErrLegacyPartitionPending}
  if u.AccountID!=s.Account&&u.Username!=s.User&&u.PeriodID!=s.Period{continue}
  if found||u.AccountID!=s.Account||u.Username!=s.User||u.PeriodID!=s.Period||int64(u.QuotaGB)!=s.TotalGB||u.SQLiteMeter==nil||u.SQLiteMeter.Store!=s.Store||u.Donation||u.FederationGrant!=""||u.SharedLegacyOperation!=""||f["quota_gb"]==nil{return nil,ErrLegacyPartitionPending}
  f["quota_gb"],e=json.Marshal(s.LocalGB);if e!=nil{return nil,e}
  f["shared_legacy_operation"],e=json.Marshal(s.Operation);if e!=nil{return nil,e}
  users[i],e=json.Marshal(f);if e!=nil{return nil,e};found=true
 }
 if !found{return nil,ErrLegacyPartitionPending}
 for _,u:=range cfg.Archived{if u.AccountID==s.Account||u.Username==s.User||u.PeriodID==s.Period{return nil,ErrLegacyPartitionPending}}
 fields["users"],e=json.Marshal(users);if e!=nil{return nil,e}
 b,e:=json.MarshalIndent(fields,"","  ");if e!=nil{return nil,e}
 return append(b,'\n'),nil
}
// ApplyLegacyPartition requires the caller's exclusive maintenance + manager
// leases. It holds the config CAS and the affected user's entry/live fences
// while precheck verifies the exact DB baseline, the private hold is fsynced,
// and commit records the real SQLite receipt and full ledger escrow. The
// callback MUST NOT re-enter config locks. Any error after marker publication
// leaves the account held. Retry accepts only the original or exact new file.
func ApplyLegacyPartition(path string,s LegacyPartitionSpec,precheck,commit func()error)(string,error){
 var after string
 if !s.valid()||precheck==nil||commit==nil{return "",ErrLegacyPartitionPending}
 e:=withSharedFrontLock(path,func()error{
  if SharedFrontPublicationPending(path){return ErrCoordinatedRecovery};if _,e:=os.Lstat(path+".carry.pending");!os.IsNotExist(e){return ErrCoordinatedRecovery}
  raw,e:=readSharedFrontPrivate(path,sharedFrontFileLimit);if e!=nil{return e}
  before:=legacyDigest(raw)==s.BeforeSHA
  var next []byte
  if before{next,e=legacyPartitionBytes(raw,s);if e!=nil{return e}}
  j:=legacyPartitionJournal{Version:1,Path:path,Spec:s}
  fresh:=!LegacyPartitionPending(path)
  if fresh{
   if !before{return ErrConcurrentChange};j.AfterSHA=legacyDigest(next)
  }else{
   j,e=readLegacyPartition(path);if e!=nil{return e}
   if j.Spec!=s||(before&&j.AfterSHA!=legacyDigest(next))||(!before&&j.AfterSHA!=legacyDigest(raw)){return ErrConcurrentChange}
  }
  cfg:=Config{path:path}
  return cfg.quiesceNames([]string{s.User},func()error{
   if e:=precheck();e!=nil{return e}
   if fresh{if e:=publishLegacyPartition(path,j);e!=nil{return e}}
   if e:=commit();e!=nil{return e}
   if before{if e:=safefile.Write(path,next,0600);e!=nil{return e}}
   if e:=safefile.SyncDir(filepath.Dir(path));e!=nil{return e}
   after=j.AfterSHA;return nil
  })
 })
 return after,e
}

// LegacyPartitionMatches verifies the exact durable hold and committed file
// before retiring any static subscription authority. The caller additionally
// holds the config snapshot lock during the atomic filesystem publication.
func LegacyPartitionMatches(c *Config,account,operation string)bool{
 if c==nil{return false}
 j,e:=readLegacyPartition(c.Path());if e!=nil{return false}
 d,e:=c.WithSnapshotDigest()
 return e==nil&&j.Spec.Account==account&&j.Spec.Operation==operation&&hex.EncodeToString(d[:])==j.AfterSHA
}

// CompleteLegacyPartition is the narrow final filesystem operation. The
// caller must retain the exclusive maintenance lease and an independently
// fsynced runtime/publication proof. No SQL or ledger authority is changed
// here. Close admission while validating and unlinking the exact marker.
func CompleteLegacyPartition(path,account,operation,authority string)error{
 return withSharedFrontLock(path,func()error{
  j,e:=readLegacyPartition(path);if e!=nil{return e}
  if j.Spec.Account!=account||j.Spec.Operation!=operation{return ErrLegacyPartitionPending}
  raw,e:=readSharedFrontPrivate(path,sharedFrontFileLimit);if e!=nil{return e}
  if legacyDigest(raw)!=j.AfterSHA{return ErrConcurrentChange}
  var c Config
  if e=json.Unmarshal(raw,&c);e!=nil{return e}
  pin,e:=LegacyAuthorityDigest(&c,account,operation);if e!=nil||pin!=authority{return ErrLegacyPartitionPending}
  c.path=path
  return c.quiesceNames([]string{j.Spec.User},func()error{
   if e:=os.Remove(legacyPartitionPath(path));e!=nil{return e}
   return safefile.SyncDir(filepath.Dir(path))
  })
 })
}
