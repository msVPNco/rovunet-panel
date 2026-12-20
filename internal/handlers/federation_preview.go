package handlers

import (
 "fmt"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/geocountry"
)

// FederationAccount selects an existing active unlimited account by immutable identity,
// never by username. This preview must not replicate finite/donation accounts.
func FederationAccount(cfg *config.Config, account, period string) (config.UserConfig,error) {
 if cfg.RecoverySealed || !federation.ID(cfg.ServerID) || !federation.ID(account) || !federation.ID(period) {
  return config.UserConfig{},fmt.Errorf("panel or account identity is not eligible")
 }
 var found *config.UserConfig
 for _,u:=range cfg.Users {
  if u.AccountID!=account {continue}
  if found!=nil || u.PeriodID!=period || u.QuotaGB!=0 || u.ExpiresAt!="" || u.Donation || u.SQLiteMeter!=nil {
   return config.UserConfig{},fmt.Errorf("account is ambiguous, finite or not eligible")
  }
  selected:=u
  found=&selected
 }
 if found==nil {return config.UserConfig{},fmt.Errorf("active account not found")}
 return *found,nil
}

func federationFeed(cfg *config.Config,u config.UserConfig,platform string)(federation.Feed,error) {
 client:=""
 switch platform {case "android":case "windows":client="windows";default:return federation.Feed{},fmt.Errorf("unknown platform")}
 data,e:=buildFeedForClient(cfg,u,client)
 if e!=nil{return federation.Feed{},fmt.Errorf("local subscription generation failed")}
 if len(data)==0{return federation.Feed{Version:1,Name:u.Username,Items:[]federation.Item{}},nil}
 return federation.DecodeFeed(data)
}

func FederationLocalFeed(cfg *config.Config,account,period,platform string)(federation.Feed,error) {
 u,e:=FederationAccount(cfg,account,period);if e!=nil{return federation.Feed{},e}
 return federationFeed(cfg,u,platform)
}

func FederationSnapshot(cfg *config.Config,account,period string,now time.Time)(federation.Snapshot,error) {
 u,e:=FederationAccount(cfg,account,period);if e!=nil{return federation.Snapshot{},e}
 a,e:=federationFeed(cfg,u,"android");if e!=nil{return federation.Snapshot{},e}
 w,e:=federationFeed(cfg,u,"windows");if e!=nil{return federation.Snapshot{},e}
 if len(a.Items)==0&&len(w.Items)==0{return federation.Snapshot{},fmt.Errorf("node has no eligible client paths")}
 return federation.Snapshot{Version:1,NodeID:cfg.ServerID,AccountID:account,PeriodID:period,Country:geocountry.Current(cfg.Path(),cfg.ServerID,now),Issued:now.UTC(),Unlimited:true,Android:a,Windows:w},nil
}
