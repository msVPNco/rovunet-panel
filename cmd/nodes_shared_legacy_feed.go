package cmd

import (
 "context"
  "encoding/json"
 "errors"
 "path/filepath"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)

// Both old status resources must belong to exactly this old authority. The
// next revision must exceed BOTH prior revisions; never replace the user's
// status with a new unrelated account or a regressed consumption counter.
func legacyStatusBaseline(publicDir string,s sharedquota.LegacyStage)(int64,error){
 if !federation.ID(s.Token){return 0,errors.New("invalid old subscription identity")}
 var max int64
 for _,suffix:=range []string{".status.json",".windows.status.json"}{
  raw,e:=readSharedFrontFile(filepath.Join(publicDir,s.Token+suffix),0644,sharedFrontProbeLimit)
  if e!=nil{return 0,errors.New("old status resource unavailable")}
  revision,e:=legacyStatusRevision(raw,s);if e!=nil{return 0,e}
  if revision>max{max=revision}
 }
 return max,nil
}

func legacyStatusRevision(raw []byte,s sharedquota.LegacyStage)(int64,error){
  var st sharedquota.Status
  if e:=sharedquota.Strict(raw,&st);e!=nil{return 0,errors.New("old status contract invalid")}
  var numeric struct{ Used *int64 `json:"used_bytes"`; Limit *int64 `json:"limit_bytes"` }
  if json.Unmarshal(raw,&numeric)!=nil||numeric.Used==nil||numeric.Limit==nil{return 0,errors.New("old status has no valid meter")}
  expiry,e:=time.Parse(time.RFC3339,st.Expires)
  if e!=nil||st.Version!=1||st.Server!=s.Server||st.Account!=s.Account||st.Period!=s.Period||expiry.Unix()!=s.Expires||st.Limit!=s.TotalGB*sharedquota.GiB||st.Used<0||st.Used>s.Confirmed||st.Revision<1||(st.State!="active"&&st.State!="limit_reached"){return 0,errors.New("old status identity, revision or usage differs")}
 return st.Revision,nil
}

// Resolve only a completed, exact local publication. The staged/pending
// account never becomes a remote-only fallback when static files are missing.
// This reads a fresh authoritative SQLite snapshot including the exact
// partition receipt operation, not a local status cache or usage estimate.
func combinedLegacyResponse(ctx context.Context,legacyPath string,l *sharedquota.Ledger,id,platform string,status bool,now time.Time)([]byte,error){
 return combinedLegacyResponseSnapshot(ctx,legacyPath,l,id,platform,status,now,false)
}

// The publication probe uses a request-local ledger clone with no durable
// remote credit. Only the exact private journal path calls with preview=true.
func combinedLegacyResponseSnapshot(ctx context.Context,legacyPath string,l *sharedquota.Ledger,id,platform string,status bool,now time.Time,preview bool)([]byte,error){

 a:=l.Account(id)
 obs,e:=inspectLegacyLocal(ctx,legacyPath,a,preview);if e!=nil{return nil,e}
 cfg,u,p:=obs.cfg,obs.user,obs.proof
 // The request owns its loaded ledger snapshot. No HTTP request writes quota
 // authority or the coordinator state; a later durable observation cannot
 // lower the status revision computed from both monotonic counters.
 if e=l.RecordLegacyPartition(p);e!=nil{return nil,e}
 var raw []byte
 if status{
  st,e:=l.LegacyCombinedStatus(id,now);if e!=nil{return nil,e}
  raw,e=json.Marshal(st);if e!=nil{return nil,e}
 }else{
  local:=federation.Feed{Version:1,Name:a.Name,Items:[]federation.Item{}}
  if !a.Revoked&&a.Expires>now.Unix()&&p.Confirmed+p.Pending<p.Limit{
   local,e=handlers.LegacySharedLocalFeed(cfg,*u,platform);if e!=nil{return nil,e}
  }
  raw,e=l.LegacyCombinedFeed(id,platform,local,now);if e!=nil{return nil,e}
 }
 if e=cfg.VerifyCurrentSnapshot();e!=nil{return nil,e}
 if config.LegacyPartitionPending(legacyPath)&&(!preview||!config.LegacyPartitionMatches(cfg,id,a.Legacy.Operation)){return nil,errors.New("local subscription cutover pending")}
 return raw,nil
}

type legacyLocalObservation struct{
 cfg *config.Config
 user *config.UserConfig
 proof sharedquota.LocalPartitionProof
}
// Use one reviewed config snapshot and the real read-only SQLite observation
// for both HTTP requests and the durable sync. No secret leaves this helper.
func inspectLegacyLocal(ctx context.Context,legacyPath string,a *sharedquota.Account,preview bool)(legacyLocalObservation,error){
 var out legacyLocalObservation
 if legacyPath==""||a==nil||a.Legacy==nil||!a.Legacy.Ready||(!preview&&config.LegacyPartitionPending(legacyPath)){return out,errors.New("combined subscription not ready")}
 cfg,e:=config.LoadFrom(legacyPath);if e!=nil{return out,e}
 x:=a.Legacy
 hash,e:=config.LegacyAuthorityDigest(cfg,a.ID,x.Operation);if e!=nil{return out,e}
 if hash!=x.PublishedSHA||cfg.ServerID!=x.Server||cfg.SharedSubscriptionFront==""||cfg.ValidateSubscriptionTokens()!=nil||cfg.RecoverySealed||cfg.SubscriptionV2||cfg.Warp.Enabled{return out,errors.New("local subscription authority changed")}
 var u *config.UserConfig
 for i:=range cfg.Users{
  v:=&cfg.Users[i]
  if v.AccountID!=a.ID&&v.PeriodID!=a.Period&&v.SubToken!=a.Token&&v.Username!=a.Name{continue}
  if u!=nil||v.AccountID!=a.ID||v.PeriodID!=a.Period||v.SubToken!=a.Token||v.Username!=a.Name{return out,errors.New("ambiguous local account")}
  u=v
 }
 for _,v:=range cfg.Archived{if v.AccountID==a.ID||v.PeriodID==a.Period||v.SubToken==a.Token||v.Username==a.Name{return out,errors.New("archived local account conflict")}}
 if u==nil||u.SQLiteMeter==nil||u.SQLiteMeter.Store!=x.Store||u.Password==""||int64(u.QuotaGB)!=x.LocalGB||handlers.SubscriptionURL(cfg,*u)==""{return out,errors.New("local credential or quota binding differs")}
 expires,e:=time.Parse(time.RFC3339,u.ExpiresAt);if e!=nil||expires.Unix()!=a.Expires{return out,errors.New("local expiry differs")}
 if e=handlers.CheckLegacyNativeExport(cfg,*u);e!=nil{return out,e}
 ctx,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 b,e:=quota.ReadPartitionedLegacy(ctx,u.SQLiteMeter.Directory,x.Server,x.Store,quota.Key{Account:a.ID,Period:a.Period},x.Operation);if e!=nil{return out,e}
 p:=sharedquota.LocalPartitionProof{Account:a.ID,Period:a.Period,Server:b.Server,Store:b.Store,Operation:b.PartitionOperation,Limit:b.Limit,Confirmed:b.Confirmed,Pending:b.Pending,Sequence:b.Sequence,Expires:b.Expires}
 if e=cfg.VerifyCurrentSnapshot();e!=nil{return out,e}
 if config.LegacyPartitionPending(legacyPath)&&(!preview||!config.LegacyPartitionMatches(cfg,a.ID,x.Operation)){return out,errors.New("local subscription cutover pending")}
 if e=noLegacyStatic(a.Token);e!=nil{return out,e}
 return legacyLocalObservation{cfg,u,p},nil
}

// Observe the completed local authority without any write access to its DB.
// Only a caller holding the coordinator lock may persist the resulting
// ledger; the menu and HTTP request use their own read-only snapshot.
func observeLegacyAccount(ctx context.Context,l *sharedquota.Ledger,path,id string)error{
 obs,e:=inspectLegacyLocal(ctx,path,l.Account(id),false);if e!=nil{return e}
 return l.RecordLegacyPartition(obs.proof)
}
func observeLegacyAccounts(ctx context.Context,l *sharedquota.Ledger,path string)(map[string]bool,error){
 blocked:=map[string]bool{};var problems []error
 for i:=range l.Accounts{
  a:=&l.Accounts[i];if a.Legacy==nil{continue}
  if !a.Legacy.Ready{blocked[a.ID]=true;continue}
  if e:=observeLegacyAccount(ctx,l,path,a.ID);e!=nil{
   blocked[a.ID]=true
   problems=append(problems,errors.New("local legacy quota observation unavailable for account "+a.ID))
  }
 }
 return blocked,errors.Join(problems...)
}
