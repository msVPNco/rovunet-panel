package cmd

import (
 "context"
 "errors"
 "fmt"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
)

// No credentials or tokens in the returned plan. The later journal must
// independently bind the same config snapshot and account, and quiesce live
// sessions before applying the SQLite partition.
type legacyMigrationPlan struct {
 Account,Period string
 Baseline quota.LegacyNativeBalance
 TotalGB,LocalGB,RemoteGB,Expires int64
}
func planLegacyMigration(ctx context.Context,cfg *config.Config,l *sharedquota.Ledger,id string,localGB int64,now time.Time)(legacyMigrationPlan,error){
 var p legacyMigrationPlan
 if cfg==nil||l==nil||l.Validate()!=nil||!federation.ID(id)||!federation.ID(cfg.ServerID)||cfg.RecoverySealed||cfg.SubscriptionV2||cfg.Warp.Enabled||cfg.ValidateSubscriptionTokens()!=nil{return p,errors.New("unsupported or invalid legacy authority")}
 var u *config.UserConfig
 for i:=range cfg.Users{if cfg.Users[i].AccountID==id{if u!=nil{return p,errors.New("ambiguous legacy account")};u=&cfg.Users[i]}}
 if u==nil{return p,errors.New("active local account not found; archived accounts require separate review")}
 if !federation.ID(u.SubToken)||!federation.ID(u.PeriodID)||u.AccountID==u.SubToken||u.AccountID==u.PeriodID||u.SubToken==u.PeriodID||config.ValidateUsername(u.Username)!=nil||u.Password==""||u.Donation||u.FederationGrant!=""||u.SharedLegacyOperation!=""||u.QuotaGB<=0||int64(u.QuotaGB)>sharedquota.MaxGB||u.SQLiteMeter==nil{return p,errors.New("account has no eligible finite native binding")}
 for _,other:=range cfg.Users{if other.AccountID==id{continue};if other.SubToken==u.SubToken||other.PeriodID==u.PeriodID||other.Username==u.Username{return p,errors.New("legacy identity conflict")}}
 for _,other:=range cfg.Archived{if other.AccountID==id||other.SubToken==u.SubToken||other.PeriodID==u.PeriodID||other.Username==u.Username{return p,errors.New("archived identity conflict")}}
 for _,a:=range l.Accounts{if a.ID==id||a.Token==u.SubToken||a.Period==u.PeriodID{return p,errors.New("coordinator identity conflict")}}
 native:=false
 for _,t:=range cfg.Tunnels{
  if !t.Enabled{continue}
  if t.Transport==config.TransportExternal{return p,errors.New("external protocol authority requires separate proof")}
  if t.Transport==config.TransportVLESS{
   if t.VLESS==nil||t.VLESS.FederationPool!=nil{return p,errors.New("legacy native listener is not eligible")}
   native=true
  }
 }
 if !native{return p,errors.New("native VLESS configuration unavailable")}
 if e:=handlers.CheckLegacyNativeExport(cfg,*u);e!=nil{return p,e}
 expiry,e:=time.Parse(time.RFC3339,u.ExpiresAt)
 if e!=nil||!expiry.After(now)||expiry.Nanosecond()!=0{return p,errors.New("account requires a future exact expiry")}
 total:=int64(u.QuotaGB)
 if localGB<1||localGB>=total{return p,errors.New("local escrow must leave at least one GiB for remote nodes")}
 db,e:=quota.Open(ctx,u.SQLiteMeter.Directory,cfg.ServerID,u.SQLiteMeter.Store);if e!=nil{return p,errors.New("legacy quota database identity unavailable")};defer db.Close()
 b,e:=db.InspectLegacyNative(ctx,quota.Key{Account:u.AccountID,Period:u.PeriodID})
 if e!=nil||b.Partitioned||b.Limit!=total*sharedquota.GiB||b.Pending!=0||(b.Expires!=0&&b.Expires!=expiry.Unix()){return p,errors.New("native baseline unavailable, changed or has outstanding reservations")}
 if b.Confirmed>localGB*sharedquota.GiB{return p,errors.New("local escrow is below confirmed consumption")}
 return legacyMigrationPlan{Account:u.AccountID,Period:u.PeriodID,Baseline:b,TotalGB:total,LocalGB:localGB,RemoteGB:total-localGB,Expires:expiry.Unix()},nil
}
func newLegacyMigrationPlanCommand(dir *string)*cobra.Command{
 var id string;var localGB int64
 c:=&cobra.Command{Use:"plan-legacy",Short:"Inspect a finite legacy account and calculate a non-mutating local/remote quota split",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if *dir!=managerRoot{return errors.New("canonical installed coordinator required")}
  cfg,e:=config.Load();if e!=nil||cfg.ValidateImported()!=nil{return errors.New("installed configuration unavailable")}
  if config.SharedFrontPublicationPending(cfg.Path()){return errors.New("shared front transition pending")}
  l,_,e:=loadManager(*dir);if e!=nil{return errors.New("coordinator ledger unavailable")}
  p,e:=planLegacyMigration(c.Context(),cfg,l,id,localGB,time.Now());if e!=nil{return e}
  if e=cfg.WithCurrentFile(func()error{return nil});e!=nil{return e}
  fmt.Fprintf(c.OutOrStdout(),"account_id: %s\nperiod_id: %s\ntotal_gib: %d\nlocal_escrow_gib: %d\nremote_ceiling_gib: %d\nconfirmed_bytes: %d\nexpires: %s\n",p.Account,p.Period,p.TotalGB,p.LocalGB,p.RemoteGB,p.Baseline.Confirmed,time.Unix(p.Expires,0).UTC().Format(time.RFC3339))
  fmt.Fprintln(c.OutOrStdout(),"Planning only; no migration, cap change, grant or subscription publication. Live authority and journal cutover still required.")
  return nil
 }}
 c.Flags().StringVar(&id,"account","","Existing local account ID");_ = c.MarkFlagRequired("account")
 c.Flags().Int64Var(&localGB,"local-gb",0,"GiB reserved exclusively for the current VPS");_ = c.MarkFlagRequired("local-gb")
 return c
}
