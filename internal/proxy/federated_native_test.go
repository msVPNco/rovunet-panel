package proxy

import (
 "context"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/quota"
)
func TestSharedQuotaDedicatedEmptyListenerFirstGrant(t *testing.T){
 ctx:=context.Background();cfg:=config.Default();cfg.ServerID=config.NewID()
 var st *quota.Store
 var b config.SQLiteBinding
 env:=startVLESS(t,false,true,func(o *VLESSOptions){
  b=config.CanonicalFederationPool(o.UsersFile,cfg.ServerID)
  need16(t,os.MkdirAll(filepath.Dir(b.Directory),0700))
  var e error
  st,e=quota.Create(ctx,b.Directory,cfg.ServerID,b.Store);need16(t,e)
  need16(t,st.FinishBootstrap(b.Directory))
  t.Cleanup(func(){st.Close()})
  cfg.Tunnels=[]config.TunnelConfig{{Tag:"vless",Transport:config.TransportVLESS,Enabled:true,VLESS:&config.VLESSConfig{Path:o.Path,FederationPool:&b}}}
  need16(t,cfg.SaveTo(o.UsersFile))
  o.QuotaStore=st;o.QuotaServer=cfg.ServerID
 })
 u:=config.UserConfig{Username:"grant",Password:"pw-grant",AccountID:config.NewID(),PeriodID:config.NewID(),FederationGrant:config.NewID(),QuotaGB:1,SQLiteMeter:&b,ExpiresAt:time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
 k:=quota.Key{Account:u.AccountID,Period:u.PeriodID}
 exp,e:=time.Parse(time.RFC3339,u.ExpiresAt);need16(t,e)
 need16(t,st.NewFederatedPeriod(ctx,k,u.QuotaBytes(),exp.Unix()))
 cfg.Users=[]config.UserConfig{u,{Username:"ordinary",Password:"pw-ordinary"}}
 need16(t,cfg.Save())
 n,e:=env.srv.ReloadUsers();need16(t,e);if n!=1{t.Fatal("dedicated listener did not admit exactly first grant",n)}
 if _,ok:=env.srv.lookupUser(env.userID("ordinary","pw-ordinary"));ok{t.Fatal("unmetered account admitted")}
 host,port:=startEchoTCP(t)
 c,_:=dialWS(t,env,testWSPath,"");defer c.conn.Close()
 need16(t,c.writeFrame(2,buildVLESSRequest(env.userID(u.Username,u.Password),1,host,port)))
 expectResponseHeader(t,c)
 payload:=make([]byte,50);need16(t,c.writeFrame(2,payload))
 if len(readUntil(t,c,nil,50))!=50{t.Fatal("first grant traffic failed")}
 end:=time.Now().Add(3*time.Second)
 for {
  a,e:=st.Read(ctx,k);need16(t,e)
  if a.Confirmed==100&&a.Pending==0{break}
  if time.Now().After(end){t.Fatal("first grant traffic not settled",a)}
  time.Sleep(20*time.Millisecond)
 }
 cfg.Tunnels[0].VLESS.FederationPool=nil;need16(t,cfg.Save())
 n,e=env.srv.ReloadUsers()
 if e==nil||n!=0{t.Fatal("dedicated binding removal did not fail closed")}
}
