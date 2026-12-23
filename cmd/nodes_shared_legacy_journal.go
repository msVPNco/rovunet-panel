package cmd

import (
 "context"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "golang.org/x/sys/unix"
)

// Private write-ahead staging record. It contains the existing token only
// to bind identity (no password). At this stage the entire old local quota
// is reserved; the local config, cap and published subscription are unchanged.
type legacyCutoverJournal struct {
 Version int
 Controller,ConfigPath,Directory string
 Stage sharedquota.LegacyStage
 Baseline quota.LegacyNativeBalance
}
const legacyCutoverFilename="legacy-cutover.pending"
func readLegacyCutover(dir string)(*legacyCutoverJournal,error){
 path:=filepath.Join(dir,legacyCutoverFilename)
 if _,e:=os.Lstat(path);os.IsNotExist(e){return nil,nil}else if e!=nil{return nil,e}
 raw,e:=privateRead(path,64<<10);if e!=nil{return nil,errors.New("legacy journal unavailable or unsafe")}
 var j legacyCutoverJournal
 if sharedquota.Strict(raw,&j)!=nil||j.Version!=1{return nil,errors.New("invalid legacy journal")}
 return &j,nil
}
func publishLegacyCutover(dir string,j legacyCutoverJournal)error{
 raw,e:=json.Marshal(j);if e!=nil{return e}
 if len(raw)>64<<10{return errors.New("legacy journal exceeds limit")}
 f,e:=os.CreateTemp(dir,".legacy-cutover-");if e!=nil{return e};name:=f.Name();defer os.Remove(name)
 if e=f.Chmod(0600);e==nil{_,e=f.Write(raw)};if e==nil{e=f.Sync()};closeErr:=f.Close();if e!=nil{return e};if closeErr!=nil{return closeErr}
 if e=unix.Renameat2(unix.AT_FDCWD,name,unix.AT_FDCWD,filepath.Join(dir,legacyCutoverFilename),unix.RENAME_NOREPLACE);e!=nil{return errors.New("legacy journal already exists or could not be published")}
 return safefile.SyncDir(dir)
}
func checkLegacyCutover(j *legacyCutoverJournal,cfg *config.Config,controller,hash,id,operation string,localGB int64)error{
 if j==nil||j.Version!=1||j.Controller!=controller||j.ConfigPath!=cfg.Path()||j.Stage.ConfigSHA!=hash||j.Stage.Account!=id||j.Stage.Operation!=operation||j.Stage.LocalGB!=localGB{return errors.New("pending legacy cutover identity or config differs")}
 s,b:=j.Stage,j.Baseline
 if b.Partitioned||b.Pending!=0||b.Server!=s.Server||b.Store!=s.Store||b.Key.Account!=s.Account||b.Key.Period!=s.Period||s.TotalGB<1||s.TotalGB>sharedquota.MaxGB||b.Limit!=s.TotalGB*sharedquota.GiB||b.Confirmed!=s.Confirmed||b.Sequence!=s.Sequence||(b.Expires!=0&&b.Expires!=s.Expires){return errors.New("legacy journal baseline differs")}
 for _,u:=range cfg.Users{
  if u.AccountID!=s.Account{continue}
  if u.Username!=s.Name||u.SubToken!=s.Token||u.PeriodID!=s.Period||int64(u.QuotaGB)!=s.TotalGB||cfg.ServerID!=s.Server||u.SQLiteMeter==nil||u.SQLiteMeter.Store!=s.Store||u.SQLiteMeter.Directory!=j.Directory{return errors.New("existing account differs from legacy journal")}
  t,e:=time.Parse(time.RFC3339,u.ExpiresAt);if e!=nil||t.Unix()!=s.Expires{return errors.New("legacy expiry differs")}
  return nil
 }
 return errors.New("existing account missing")
}
// prepareLegacyCutover is internal; no public command starts or activates a
// migration yet. Journal is fsynced BEFORE staged ledger publication. Exact
// retries recover an interrupted stage; they never lower the local cap or
// give access to remote budget. Later cutover must use a live entry fence,
// exact baseline CAS and complete publication/runtime proof.
func prepareLegacyCutover(ctx context.Context,dir,path,id,operation string,localGB int64,now time.Time)(legacyCutoverJournal,error){
 var zero legacyCutoverJournal
 if !federation.ID(id)||!federation.ID(operation){return zero,errors.New("invalid cutover identity")}
 maintenance,e:=config.LockSharedFrontMaintenance(path,true);if e!=nil{return zero,e};defer maintenance()
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return zero,e};defer unlock()
 cfg,e:=config.LoadFrom(path);if e!=nil{return zero,e}
 if config.SharedFrontPublicationPending(path)||cfg.RecoverySealed{return zero,errors.New("configuration recovery pending")}
 l,_,e:=loadManager(dir);if e!=nil{return zero,e}
 digest,e:=cfg.WithSnapshotDigest();if e!=nil{return zero,e};hash:=hex.EncodeToString(digest[:])
 j,e:=readLegacyCutover(dir);if e!=nil{return zero,e};fresh:=j==nil
 if fresh{
  p,e:=planLegacyMigration(ctx,cfg,l,id,localGB,now);if e!=nil{return zero,e}
  for _,u:=range cfg.Users{if u.AccountID==p.Account{
   j=&legacyCutoverJournal{Version:1,Controller:l.Controller,ConfigPath:cfg.Path(),Directory:u.SQLiteMeter.Directory,Stage:sharedquota.LegacyStage{Account:u.AccountID,Token:u.SubToken,Name:u.Username,Period:u.PeriodID,Server:p.Baseline.Server,Store:p.Baseline.Store,Operation:operation,ConfigSHA:hash,TotalGB:p.TotalGB,LocalGB:p.LocalGB,Expires:p.Expires,Confirmed:p.Baseline.Confirmed,Sequence:p.Baseline.Sequence},Baseline:p.Baseline};break
  }}
 }
 if e=checkLegacyCutover(j,cfg,l.Controller,hash,id,operation,localGB);e!=nil{return zero,e}
 if e=l.StageLegacy(j.Stage,now);e!=nil{return zero,e}
 e=cfg.WithCurrentFile(func()error{
  if fresh{if e:=publishLegacyCutover(dir,*j);e!=nil{return e}}
  return saveManager(dir,l)
 })
 if e!=nil{return zero,e}
 return *j,nil
}
