package cmd

import (
 "context"
 "path/filepath"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)
func TestSharedQuotaLegacyMigrationPlan(t *testing.T){
 ctx:=context.Background();now:=time.Now().Truncate(time.Second)
 server,store:=sharedquota.ID(),sharedquota.ID()
 dir:=filepath.Join(t.TempDir(),"quota")
 db,e:=quota.Create(ctx,dir,server,store);if e!=nil{t.Fatal(e)};defer db.Close()
 if e=db.FinishBootstrap(dir);e!=nil{t.Fatal(e)}
 u:=config.UserConfig{Username:"fixture",Password:"fixture-only",AccountID:sharedquota.ID(),PeriodID:sharedquota.ID(),SubToken:sharedquota.ID(),QuotaGB:5,ExpiresAt:now.Add(time.Hour).Format(time.RFC3339),SQLiteMeter:&config.SQLiteBinding{Directory:dir,Store:store}}
 k:=quota.Key{Account:u.AccountID,Period:u.PeriodID}
 if e=db.NewPeriod(ctx,k,u.QuotaBytes());e!=nil{t.Fatal(e)}
 if e=db.ReserveNative(ctx,k,"first","up",500);e!=nil{t.Fatal(e)}
 if e=db.Settle(ctx,k,"first",500);e!=nil{t.Fatal(e)}
 cfg:=&config.Config{ServerID:server,Users:[]config.UserConfig{u},Tunnels:[]config.TunnelConfig{{Tag:"native",Enabled:true,Transport:config.TransportVLESS,VLESS:&config.VLESSConfig{}}}}
 l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.ID()}
 p,e:=planLegacyMigration(ctx,cfg,l,u.AccountID,2,now)
 if e!=nil||p.Account!=u.AccountID||p.Period!=u.PeriodID||p.TotalGB!=5||p.LocalGB!=2||p.RemoteGB!=3||p.Baseline.Confirmed!=500||p.Baseline.Partitioned{t.Fatal("bad migration plan",e)}
 if lim,e:=db.Limit(ctx,k);e!=nil||lim!=u.QuotaBytes()||len(l.Accounts)!=0{t.Fatal("preflight changed authority",e)}
 if _,e=planLegacyMigration(ctx,cfg,l,u.AccountID,5,now);e==nil{t.Fatal("no remote budget accepted")}
 cfg.Archived=[]config.ArchivedUser{{UserConfig:u}}
 if _,e=planLegacyMigration(ctx,cfg,l,u.AccountID,2,now);e==nil{t.Fatal("archived token collision accepted")}
 cfg.Archived=nil
 cfg.Users[0].SQLiteMeter=&config.SQLiteBinding{Directory:dir,Store:sharedquota.ID()}
 if _,e=planLegacyMigration(ctx,cfg,l,u.AccountID,2,now);e==nil{t.Fatal("foreign DB identity accepted")}
 cfg.Users[0]=u
 if e=db.ReserveNative(ctx,k,"pending","down",1);e!=nil{t.Fatal(e)}
 if _,e=planLegacyMigration(ctx,cfg,l,u.AccountID,2,now);e==nil{t.Fatal("pending reservation accepted")}
 if e=db.Settle(ctx,k,"pending",1);e!=nil{t.Fatal(e)}
 cfg.Tunnels=append(cfg.Tunnels,config.TunnelConfig{Enabled:true,Transport:config.TransportExternal})
 if _,e=planLegacyMigration(ctx,cfg,l,u.AccountID,2,now);e==nil{t.Fatal("unproven external protocol accepted")}
}
