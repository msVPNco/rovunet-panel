package cmd

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "os"
 "path/filepath"
 "reflect"
 "syscall"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/msVPNco/rovunet-panel/internal/transport"
)

// Stored in the original private cutover journal BEFORE the static exchange.
// Proven is durable only after the actual runtime/HTTPS proof succeeds.
// Neither a preview nor the journal alone opens any remote ledger credit.
type legacyPublicationProof struct{
 BindingSHA string
 PriorRevision int64
 OldSHA [4]string
 Proven bool
}
func legacyResourceDigest(b []byte)string{h:=sha256.Sum256(b);return hex.EncodeToString(h[:])}
func legacyPublicationSHA(v string)bool{b,e:=hex.DecodeString(v);return e==nil&&len(b)==32&&hex.EncodeToString(b)==v}

func legacyPublicDir()string{return filepath.Join(transport.SubscriptionDir,"sub")}
func checkLegacyPublicDir(dir string)error{
 real,e:=filepath.EvalSymlinks(dir)
 if e!=nil||real!=dir{return errors.New("legacy publication directory unsafe")}
 for p:=dir;;p=filepath.Dir(p){
  st,e:=os.Lstat(p);if e!=nil{return e}
  own,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||!st.IsDir()||(own.Uid!=0&&own.Uid!=uint32(os.Geteuid()))||st.Mode().Perm()&0022!=0&&!(p!=dir&&own.Uid==0&&st.Mode()&os.ModeSticky!=0){return errors.New("legacy publication directory not owner controlled")}
  if p=="/"{break}
 }
 return nil
}
func readLegacyPublicResource(path string)([]byte,error){
 if e:=checkLegacyPublicDir(filepath.Dir(path));e!=nil{return nil,e}
 f,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return nil,e};defer f.Close()
 st,e:=f.Stat();if e!=nil{return nil,e};own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0644||st.Size()<=0||st.Size()>sharedFrontProbeLimit{return nil,errors.New("legacy public resource unavailable or unsafe")}
 raw,e:=io.ReadAll(io.LimitReader(f,sharedFrontProbeLimit+1));if e!=nil||int64(len(raw))!=st.Size(){return nil,errors.New("legacy public resource changed")}
 return raw,nil
}
func noLegacyStatic(token string)error{
 if !federation.ID(token){return errors.New("invalid old token")}
 if e:=checkLegacyPublicDir(legacyPublicDir());e!=nil{return e}
 for _,suffix:=range sharedFrontProbeSuffixes{if _,e:=os.Lstat(filepath.Join(legacyPublicDir(),token+suffix));!os.IsNotExist(e){return errors.New("old static authority still present")}}
 return nil
}

func legacyPublicationAccount(l *sharedquota.Ledger,j *legacyCutoverJournal,id string)(*sharedquota.Account,error){
 if j==nil||j.Version!=1||j.Stage.Account!=id||j.Controller!=l.Controller{return nil,errors.New("legacy publication journal identity differs")}
 a:=l.Account(id);s:=j.Stage
 if a==nil||a.Legacy==nil||a.Period!=s.Period||a.Token!=s.Token||a.Name!=s.Name||a.QuotaGB!=s.TotalGB||a.Expires!=s.Expires{return nil,errors.New("legacy publication account differs")}
 x:=a.Legacy
 if x.Operation!=s.Operation||x.Server!=s.Server||x.Store!=s.Store||x.BeforeSHA!=s.ConfigSHA||x.LocalGB!=s.LocalGB||x.InitialConfirmed!=s.Confirmed||x.InitialSequence!=s.Sequence||!x.Partitioned{return nil,errors.New("legacy publication lacks exact partition")}
 if !x.Ready&&(a.AvailableGB()!=0||len(a.Grants)!=0||a.ReservedGB()!=s.TotalGB){return nil,errors.New("staged account released remote credit")}
 return a,nil
}
func captureLegacyPublication(cfg *config.Config,j *legacyCutoverJournal)(legacyPublicationProof,error){
 var p legacyPublicationProof
 s:=j.Stage
 if !config.LegacyPartitionMatches(cfg,s.Account,s.Operation)||cfg.SharedSubscriptionFront==""||cfg.ValidateSubscriptionTokens()!=nil{return p,errors.New("committed, held legacy authority required")}
 h,e:=config.LegacyAuthorityDigest(cfg,s.Account,s.Operation);if e!=nil{return p,e}
 p,e=captureLegacyStatic(cfg,j);if e!=nil{return p,e};p.BindingSHA=h
 return p,nil
}
func captureLegacyStatic(cfg *config.Config,j *legacyCutoverJournal)(legacyPublicationProof,error){
 var p legacyPublicationProof
 s:=j.Stage
 u:=cfg.GetUser(s.Name);if u==nil||u.AccountID!=s.Account||u.SubToken!=s.Token||u.PeriodID!=s.Period||u.SQLiteMeter==nil||u.SQLiteMeter.Directory!=j.Directory{return p,errors.New("legacy publication identity changed")}
 for i,suffix:=range sharedFrontProbeSuffixes{
  raw,e:=readLegacyPublicResource(filepath.Join(legacyPublicDir(),s.Token+suffix));if e!=nil{return p,e}
  p.OldSHA[i]=legacyResourceDigest(raw)
  if i<2{
   old,e:=federation.DecodeFeed(raw);if e!=nil{return p,errors.New("old subscription invalid")}
   platform:="android";if i==1{platform="windows"}
   expected,e:=handlers.LegacySharedLocalFeed(cfg,*u,platform)
   if e!=nil||len(old.Items)==0||!reflect.DeepEqual(old,expected){return p,errors.New("old local feed differs from exact current credential renderer")}
  }else{
   revision,e:=legacyStatusRevision(raw,s);if e!=nil{return p,e}
   if revision>p.PriorRevision{p.PriorRevision=revision}
  }
 }
 return p,cfg.VerifyCurrentSnapshot()
}
func validateLegacyPublication(cfg *config.Config,j *legacyCutoverJournal)error{
 p:=j.Publication
 if p==nil||!legacyPublicationSHA(p.BindingSHA)||p.PriorRevision<1||j.ConfigPath!=cfg.Path(){return errors.New("legacy publication proof unavailable")}
 for _,h:=range p.OldSHA{if !legacyPublicationSHA(h){return errors.New("legacy resource digest unavailable")}}
 got,e:=config.LegacyAuthorityDigest(cfg,j.Stage.Account,j.Stage.Operation);if e!=nil||got!=p.BindingSHA{return errors.New("legacy publication binding changed")}
 held:=config.LegacyPartitionPending(cfg.Path())
 if held&&!config.LegacyPartitionMatches(cfg,j.Stage.Account,j.Stage.Operation)||!held&&!p.Proven{return errors.New("unproven or foreign cutover hold")}
 return nil
}

// HTTP preview operates on the request's loaded ledger (never persist it),
// after the four static paths disappear. Only the original local items can
// appear during proof: allocation remains forbidden in the durable ledger.
func previewLegacyPublication(ctx context.Context,path string,l *sharedquota.Ledger,j *legacyCutoverJournal,id,platform string,status bool,now time.Time)([]byte,error){
 a,e:=legacyPublicationAccount(l,j,id);if e!=nil||a.Legacy.Ready{return nil,errors.New("legacy preview not staged")}
 cfg,e:=config.LoadFrom(path);if e!=nil{return nil,e}
 if e=validateLegacyPublication(cfg,j);e!=nil{return nil,e}
 if e=noLegacyStatic(j.Stage.Token);e!=nil{return nil,e}
 if e=l.FinalizeLegacyCutover(id,j.Stage.Operation,j.Publication.BindingSHA,j.Publication.PriorRevision,now);e!=nil{return nil,e}
 raw,e:=combinedLegacyResponseSnapshot(ctx,path,l,id,platform,status,now,true);if e!=nil{return nil,e}
 if e=noLegacyStatic(j.Stage.Token);e!=nil{return nil,e}
 return raw,nil
}
type legacyPublicationRuntime struct{
 // check must verify actual native cap authority and installed front/service.
 check func(context.Context,*config.Config,*legacyCutoverJournal)error
 // prove must independently check all four direct + HTTPS resources.
 prove func(context.Context,*config.Config,*legacyCutoverJournal)error
}

// Complete an exact staged partition with a private, forward-recoverable
// publication. No public migration command calls this yet. Across any crash
// before proof, hold and full escrow remain; after durable proof, a crash
// between unlink and ledger save leaves only the strict reduced local slice.
func finishStagedLegacyCutover(ctx context.Context,dir,path,id,operation string,runtime legacyPublicationRuntime,now time.Time)error{
 if runtime.check==nil||runtime.prove==nil{return errors.New("runtime proof required")}
 maintenance,e:=config.LockSharedFrontMaintenance(path,true);if e!=nil{return e};defer maintenance()
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return e};defer unlock()
 if e=requireNoManagerStandby(dir);e!=nil{return e}
 j,e:=readLegacyCutover(dir);if e!=nil||j==nil||j.ConfigPath!=path||j.Stage.Operation!=operation{return errors.New("exact cutover journal required")}
 l,_,e:=loadManager(dir);if e!=nil{return e}
 a,e:=legacyPublicationAccount(l,j,id);if e!=nil{return e}
 cfg,e:=config.LoadFrom(path);if e!=nil{return e}
 file:=filepath.Join(dir,legacyCutoverFilename)
 if a.Legacy.Ready{
  // Recovery of a committed ledger with an unlinked-but-not-yet-cleaned journal.
  if j.Publication==nil||!j.Publication.Proven||config.LegacyPartitionPending(path)||a.Legacy.PublishedSHA!=j.Publication.BindingSHA||a.Legacy.PriorRevision!=j.Publication.PriorRevision{return errors.New("committed authority differs from publication proof")}
  if e=validateLegacyPublication(cfg,j);e!=nil{return e}
  if e=noLegacyStatic(j.Stage.Token);e!=nil{return e}
  if e=os.Remove(file);e!=nil{return e};return safefile.SyncDir(dir)
 }
 if a.Expires<=now.Unix(){return errors.New("legacy account expired; full escrow retained")}
 if e=runtime.check(ctx,cfg,j);e!=nil{return e}
 if j.Publication==nil{
  p,e:=captureLegacyPublication(cfg,j);if e!=nil{return e};j.Publication=&p
  if e=atomicJSON(file,j);e!=nil{return e}
 }
 if e=validateLegacyPublication(cfg,j);e!=nil{return e}
 if config.LegacyPartitionPending(path){
  if e=handlers.RetireLegacyStaticResources(cfg,id,operation,j.Publication.OldSHA);e!=nil{return e}
 }
 if e=noLegacyStatic(j.Stage.Token);e!=nil{return e}
 // The request-local preview will independently inspect the exact receipt.
 if e=runtime.prove(ctx,cfg,j);e!=nil{return e}
 if e=runtime.check(ctx,cfg,j);e!=nil{return e}
 if e=validateLegacyPublication(cfg,j);e!=nil{return e}
 if e=cfg.VerifyCurrentSnapshot();e!=nil{return e}
 if e=noLegacyStatic(j.Stage.Token);e!=nil{return e}
 if !j.Publication.Proven{j.Publication.Proven=true;if e=atomicJSON(file,j);e!=nil{return e}}
 if config.LegacyPartitionPending(path){
  if e=config.CompleteLegacyPartition(path,id,operation,j.Publication.BindingSHA);e!=nil{return e}
 }
 // Durable proof precedes the only step that can reopen remote credit.
 // This ledger is still exclusively locked, and no old static route remains.
 if e=l.FinalizeLegacyCutover(id,operation,j.Publication.BindingSHA,j.Publication.PriorRevision,now);e!=nil{return e}
 if e=saveManager(dir,l);e!=nil{return e}
 if e=os.Remove(file);e!=nil{return e};return safefile.SyncDir(dir)
}
