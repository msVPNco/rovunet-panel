package handlers

import (
 "context"
 "fmt"
 "net"
 "strconv"
 "os/exec"
 "path/filepath"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/coreinstall"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/geocountry"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/msVPNco/rovunet-panel/internal/service"
)

// FederatedNode uses the installed strict quota pool. It intentionally refuses
// a legacy or incompletely migrated node, rather than silently relying on
// delayed traffic counters.
type FederatedNode struct{Cfg *config.Config}
func (n FederatedNode) pool(r sharedquota.NodeRecord,ready bool)(*quota.Store,config.SQLiteBinding,string,error){
 c:=n.Cfg
 if e:=c.RefreshIfChanged();e!=nil{return nil,config.SQLiteBinding{},"",e}
 if c.ServerID!=r.Grant.Node||c.RecoverySealed||c.HasCarryHold("")||config.FiniteUpgradePending(c.Path(),""){return nil,config.SQLiteBinding{},"",fmt.Errorf("node identity or recovery state not ready")}
 var native *config.TunnelConfig
 for i:=range c.Tunnels{
  t:=&c.Tunnels[i];if t.Enabled&&t.VLESS!=nil{
   if ready&&(native!=nil||c.VLESSFront(t)==nil){return nil,config.SQLiteBinding{},"",fmt.Errorf("strict native quota listener required")}
   native=t
  }
 }
 if ready&&native==nil{return nil,config.SQLiteBinding{},"",fmt.Errorf("strict native quota listener required")}
 dir:=finiteLedgerDirectory(c,c.Path())
 binding:=config.SQLiteBinding{Directory:dir,Store:digest([]byte(c.ServerID+"/finite-pool-v1"))[:32]}
 if native!=nil&&native.VLESS.FederationPool!=nil{
  canonical:=config.CanonicalFederationPool(c.Path(),c.ServerID)
  if *native.VLESS.FederationPool!=canonical||binding!=canonical{return nil,binding,"",fmt.Errorf("dedicated native pool binding drift")}
 }
 for _,u:=range c.Users{
  if ready&&u.QuotaGB>0&&(u.SQLiteMeter==nil||*u.SQLiteMeter!=binding){return nil,binding,"",fmt.Errorf("complete the native finite-account migration before federation")}
 }
 store,e:=quota.Open(context.Background(),binding.Directory,c.ServerID,binding.Store)
 if e!=nil{return nil,binding,"",fmt.Errorf("strict finite quota store unavailable: %w",e)}
 tag:="";if native!=nil{tag=native.Tag};return store,binding,tag,nil
}
func federatedUser(r sharedquota.NodeRecord,b config.SQLiteBinding)config.UserConfig{
 return config.UserConfig{Username:r.Username(),Password:r.Password,SubToken:r.Token,AccountID:r.LocalAccount(),PeriodID:r.LocalPeriod(),QuotaGB:int(r.Grant.GB),ExpiresAt:time.Unix(r.Grant.Expires,0).UTC().Format(time.RFC3339),SQLiteMeter:&b,FederationGrant:r.Grant.ID}
}
func sameFederated(u *config.UserConfig,v config.UserConfig)bool{
 if u==nil||u.SQLiteMeter==nil||v.SQLiteMeter==nil{return false}
 return u.Username==v.Username&&u.Password==v.Password&&u.SubToken==v.SubToken&&u.AccountID==v.AccountID&&u.PeriodID==v.PeriodID&&u.QuotaGB==v.QuotaGB&&u.ExpiresAt==v.ExpiresAt&&u.FederationGrant==v.FederationGrant&&*u.SQLiteMeter==*v.SQLiteMeter&&!u.Donation
}
func (n FederatedNode) Provision(r sharedquota.NodeRecord)error{
 if r.Grant.Expires<=time.Now().Unix(){return fmt.Errorf("expired grant")}
 store,b,_,e:=n.pool(r,true);if e!=nil{return e};defer store.Close()
 c:=n.Cfg;u:=federatedUser(r,b)
 old:=c.GetUser(u.Username)
 if old!=nil&&!sameFederated(old,u){return fmt.Errorf("node username or binding collision")}
 for _,arch:=range c.Archived{if arch.Username==u.Username{return fmt.Errorf("retired grant cannot reopen")}}
 if e=store.NewFederatedPeriod(context.Background(),quota.Key{Account:u.AccountID,Period:u.PeriodID},u.QuotaBytes(),r.Grant.Expires);e!=nil{return e}
 if old==nil{
  // The SQL period and exact binding are durable BEFORE any credential
  // enters the config. Save is CAS; a retry uses the same local IDs.
  c.AddUser(u);if e=c.Save();e!=nil{return e}
 }
 // No unmetered SSH/SOCKS account is created. Existing bridge-aware cores
 // generate their credentials via the ordinary guarded synchronization.
 if e=coreinstall.Sync(c.Users);e!=nil{return fmt.Errorf("strict core synchronization pending: %w",e)}
 if e=EnsureExpiryTimer(c);e!=nil{return e}
 return nil
}
func quotaState(s *quota.Store,r sharedquota.NodeRecord)(quota.Metadata,error){
 m,e:=s.Metadata(context.Background(),quota.Key{Account:r.LocalAccount(),Period:r.LocalPeriod()})
 if e!=nil{return m,e}
 if m.LimitKind!="finite"||m.Limit!=r.Grant.GB*sharedquota.GiB||m.Confirmed<0||m.Pending<0||m.Confirmed>m.Limit||m.Pending>m.Limit-m.Confirmed{return m,fmt.Errorf("quota binding mismatch")}
 return m,nil
}
func (n FederatedNode) Inspect(r sharedquota.NodeRecord)(sharedquota.Report,error){
 store,b,tag,e:=n.pool(r,true);if e!=nil{return sharedquota.Report{},e};defer store.Close()
 m,e:=quotaState(store,r);if e!=nil{return sharedquota.Report{},e}
 result:=sharedquota.Report{Confirmed:m.Confirmed,Pending:m.Pending,Country:geocountry.Current(n.Cfg.Path(),n.Cfg.ServerID,time.Now())}
 u:=n.Cfg.GetUser(r.Username())
 if m.State!="active"||u==nil||u.Expired(time.Now())||m.Confirmed>=m.Limit{return result,nil}
 if !sameFederated(u,federatedUser(r,b)){return result,fmt.Errorf("federated credential drift")}
 // Use only the native quota listener and the existing audited SQL bridges.
 // Other protocols (including unmetered SSH, WARP and donation) are ineligible.
 for _,platform:=range []string{"android","windows"}{
  f,e:=federationFeed(n.Cfg,*u,platform);if e!=nil{return result,e}
  paths:=[]federation.Item{}
  for _,p:=range f.Items{if p.ID==tag||coreinstall.UsesQuotaBridge(p.ID){paths=append(paths,p)}}
  f.Items=paths
  if platform=="android"{result.Android=&f}else{result.Windows=&f}
 }
 return result,nil
}
func (n FederatedNode) Close(r sharedquota.NodeRecord)(sharedquota.Report,error){
 // Closing must be acknowledged by the exact SQLite authority, not inferred
 // from a missing subscription or a failed network probe.
 store,b,_,e:=n.pool(r,false);if e!=nil{return sharedquota.Report{},e};defer store.Close()
 c:=n.Cfg;u:=c.GetUser(r.Username())
 if u!=nil&&!sameFederated(u,federatedUser(r,b)){return sharedquota.Report{},fmt.Errorf("federated credential drift; do not reclaim")}
 k:=quota.Key{Account:r.LocalAccount(),Period:r.LocalPeriod()}
 if e=store.CloseFederatedPeriod(context.Background(),k,"close:"+r.Grant.ID,r.Grant.GB*sharedquota.GiB,r.Grant.Expires);e!=nil{return sharedquota.Report{},e}
 if u!=nil{
  c.RemoveUser(u.Username)
  // Config.Save drains native access leases before confirming removal.
  if e=c.Save();e!=nil{return sharedquota.Report{},e}
 }
 if e=coreinstall.Sync(c.Users);e!=nil{return sharedquota.Report{},e}
 // Guarded existing writer retires stale local URLs; no feed may be
 // published from a closed grant by the coordinator.
 if e=WriteSubscriptions(c,federationQuiet{});e!=nil{return sharedquota.Report{},e}
 m,e:=quotaState(store,r);if e!=nil||m.State!="closed"{return sharedquota.Report{},fmt.Errorf("close not proven")}
 return sharedquota.Report{Confirmed:m.Confirmed,Pending:m.Pending,Country:geocountry.Current(c.Path(),c.ServerID,time.Now())},nil
}

type federationQuiet struct{}
func (federationQuiet) Info(string){}
func (federationQuiet) Success(string){}
func (federationQuiet) Warning(string){}
func (federationQuiet) Error(string){}
func (federationQuiet) Print(string){}


// CheckReadiness reuses the actual strict finite quota pool checks. It
// additionally requires the native listener and its front to be active.
func(n FederatedNode) CheckReadiness(ctx context.Context,node string)error{
 return n.checkReadiness(node,func(name string)error{
  c,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
  unit:=service.TunnelServiceName(name)+".service"
  if e:=exec.CommandContext(c,"systemctl","is-active","--quiet",unit).Run();e!=nil{return fmt.Errorf("required tunnel service not active")}
  if t:=n.Cfg.GetTunnel(name);t!=nil&&t.VLESS!=nil{
   b:=config.SQLiteBinding{Directory:finiteLedgerDirectory(n.Cfg,n.Cfg.Path()),Store:digest([]byte(n.Cfg.ServerID+"/finite-pool-v1"))[:32]}
   if e:=verifyNativeMainProcess(c,unit,n.Cfg,t,b);e!=nil{return e}
   return verifyNativeLoopback(c,unit,t.VLESS.Port)
  }
  if t:=n.Cfg.GetTunnel(name);t!=nil&&t.Naive!=nil{
   for i:=range n.Cfg.Tunnels{
    native:=&n.Cfg.Tunnels[i]
    if native.VLESS!=nil&&native.VLESS.Front==name&&native.VLESS.FederationPool!=nil{
     if e:=verifyDedicatedFrontProcess(c,unit,filepath.Join(config.TunnelDir(name),"Caddyfile"));e!=nil{return e}
    }
   }
   return verifyPublicTLSAt(c,net.JoinHostPort("127.0.0.1",strconv.Itoa(t.Naive.Port)),t.Domain,nil)
  }
  return fmt.Errorf("unexpected readiness service")
 })
}
func(n FederatedNode) checkReadiness(node string,active func(string)error)error{
 if n.Cfg==nil||!federation.ID(node)||active==nil{return fmt.Errorf("node readiness unavailable")}
 store,_,tag,e:=n.pool(sharedquota.NodeRecord{Grant:sharedquota.Grant{Node:node}},true)
 if e!=nil{return e}
 defer store.Close()
 native:=n.Cfg.GetTunnel(tag)
 front:=n.Cfg.VLESSFront(native)
 if front==nil||!front.Enabled{return fmt.Errorf("native quota front not enabled")}
 if e=active(tag);e!=nil{return e}
 return active(front.Tag)
}
