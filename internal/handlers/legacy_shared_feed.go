package handlers

import (
 "errors"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/coreinstall"
 "github.com/msVPNco/rovunet-panel/internal/federation"
)

// CheckLegacyNativeExport rejects even a separately installed core with a
// credential for this account. Hiding an existing external path is not a
// substitute for proving its metering/authority. The live cutover must also
// verify the active service and entry fence.
func CheckLegacyNativeExport(cfg *config.Config,u config.UserConfig)error{
 if cfg==nil||cfg.RecoverySealed||cfg.SubscriptionV2||cfg.Warp.Enabled||u.SQLiteMeter==nil||u.QuotaGB<=0||u.Donation||u.FederationGrant!=""{return errors.New("legacy native account not eligible")}
 for _,t:=range cfg.Tunnels{
  if !t.Enabled{continue}
  if t.Transport==config.TransportExternal||(t.Transport==config.TransportVLESS&&(t.VLESS==nil||t.VLESS.FederationPool!=nil)){return errors.New("legacy external or dedicated authority unsupported")}
 }
 cores,e:=coreinstall.Profiles(u)
 if e!=nil||len(cores)!=0{return errors.New("legacy external profile authority unavailable or unsupported")}
 return nil
}

// LegacySharedLocalFeed consumes the original subscription renderer so the
// existing local IDs, links and credential derivation are unchanged. Only the
// caller's exact identity-checked, read-only snapshot may be passed here.
func LegacySharedLocalFeed(cfg *config.Config,u config.UserConfig,platform string)(federation.Feed,error){
 if e:=CheckLegacyNativeExport(cfg,u);e!=nil{return federation.Feed{},e}
 f,e:=federationFeed(cfg,u,platform);if e!=nil{return federation.Feed{},e}
 if e=CheckLegacyNativeExport(cfg,u);e!=nil{return federation.Feed{},e}
 return f,nil
}
