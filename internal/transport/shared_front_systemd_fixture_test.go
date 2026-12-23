package transport

import (
 "fmt"
 "context"
 "time"
 "bytes"
 "bufio"
 "crypto/rand"
 "crypto/sha1"
 "crypto/tls"
 "crypto/x509"
 "encoding/base64"
 "encoding/binary"
 "io"
 "net"
 "net/http"
 "os"
 "path/filepath"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/keys"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/service"
)

// Only the root disposable-runner script invokes this helper. It seeds a
// legacy installation using the same generators as the test-overlay CLI,
// or models process interruption immediately after the journaled apply.
// It does not replace, disable or fake any CLI runtime proof.
func TestSharedQuotaFrontSystemdFixtureSeed(t *testing.T){
 mode:=os.Getenv("ROVUNET_SHARED_FRONT_FIXTURE_MODE")
 if mode==""{t.Skip("disconnected systemd fixture only")}
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Geteuid()!=0{t.Fatal("disposable root runner required")}
 a,e:=os.Stat("/proc/self/ns/net");if e!=nil{t.Fatal(e)}
 b,e:=os.Stat("/run/netns/rovunet-shared-front-fixture");if e!=nil||!os.SameFile(a,b){t.Fatal("isolated namespace required")}
 const token="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
 const finiteID="11111111111111111111111111111111"
 const operation="44444444444444444444444444444444"
 path:=filepath.Join(config.TunnelDir("naive"),"Caddyfile")
 if mode=="seed"{
  unitPath:="/etc/systemd/system/rovunet-naive.service"
  for _,p:=range []string{config.DefaultConfigFile,path,unitPath}{if _,e=os.Lstat(p);!os.IsNotExist(e){t.Fatal("existing fixture path refused")}}
  cfg:=config.Default()
  cfg.PublicAddress="203.0.113.7"
  cfg.ServerID="55555555555555555555555555555555"
  cfg.Users=[]config.UserConfig{{Username:"fixture-alice",Password:"fixture-password-123",SubToken:token,AccountID:"cccccccccccccccccccccccccccccccc",PeriodID:"dddddddddddddddddddddddddddddddd"}}
  dbDir:="/var/lib/rovunet-quota/legacy-fixture"
  if e=os.MkdirAll(filepath.Dir(dbDir),0700);e!=nil{t.Fatal(e)}
  storeID:="22222222222222222222222222222222"
  finite:=config.UserConfig{Username:"fixture-finite",Password:"fixture-finite-password",AccountID:finiteID,PeriodID:"33333333333333333333333333333333",SubToken:"66666666666666666666666666666666",QuotaGB:5,ExpiresAt:time.Now().UTC().Add(2*time.Hour).Truncate(time.Second).Format(time.RFC3339),SQLiteMeter:&config.SQLiteBinding{Directory:dbDir,Store:storeID}}
  cfg.Users=append(cfg.Users,finite)
  ctx:=context.Background()
  db,e:=quota.Create(ctx,dbDir,cfg.ServerID,storeID);if e!=nil{t.Fatal(e)};defer db.Close()
  if e=db.FinishBootstrap(dbDir);e!=nil{t.Fatal(e)}
  k:=quota.Key{Account:finite.AccountID,Period:finite.PeriodID}
  if e=db.NewPeriod(ctx,k,finite.QuotaBytes());e!=nil{t.Fatal(e)}
  if e=db.ReserveNative(ctx,k,"existing-usage","up",500);e!=nil{t.Fatal(e)}
  if e=db.Settle(ctx,k,"existing-usage",500);e!=nil{t.Fatal(e)}
  secret:=filepath.Join(config.TunnelDir("vless"),"vless.secret")
  if e=os.MkdirAll(filepath.Dir(secret),0700);e!=nil{t.Fatal(e)}
  if e=keys.GenerateVLESSSecret(secret);e!=nil{t.Fatal(e)}
  cfg.Tunnels=[]config.TunnelConfig{{Tag:"naive",Transport:config.TransportNaive,Enabled:true,Backend:config.BackendSOCKS,Domain:"shared-fixture.example.com",Naive:&config.NaiveConfig{Port:443,Email:"owner@example.com",DecoyURL:"http://127.0.0.1:29999",User:"fixture-alice",Password:"fixture-password-123"}}}
  cfg.Tunnels=append(cfg.Tunnels,config.TunnelConfig{Tag:"vless",Enabled:true,Transport:config.TransportVLESS,Backend:config.BackendDirect,Domain:"shared-fixture.example.com",VLESS:&config.VLESSConfig{Port:2053,Path:"/native",Front:"naive",SecretFile:secret}})
  if e=cfg.ValidateImported();e!=nil{t.Fatal(e)}
  if e=cfg.SaveTo(config.DefaultConfigFile);e!=nil{t.Fatal(e)}
  body,e:=buildNaiveForConfig(cfg.GetTunnel("naive"),cfg);if e!=nil{t.Fatal(e)}
  if e=os.MkdirAll(filepath.Dir(path),0700);e!=nil{t.Fatal(e)}
  if e=os.WriteFile(path,[]byte(body),0600);e!=nil{t.Fatal(e)}
  name:=service.TunnelServiceName("naive")
  unit:=service.RenderUnit(&service.Unit{Name:name,Description:"Rovunet Panel NaiveProxy: naive",ExecStartPre:"+/usr/local/bin/rovunet subscriptions-before-serve",ExecStart:fmt.Sprintf("/usr/local/bin/caddy-naive run --config %s --adapter caddyfile",path),User:"root",Group:"root",After:"network.target",Restart:"always",WorkingDir:filepath.Dir(path)})
  if e=os.WriteFile(unitPath,[]byte(unit),0644);e!=nil{t.Fatal(e)}
  if e=os.Chmod(unitPath,0644);e!=nil{t.Fatal(e)}
  // Same native unit generator/arguments as installed non-dedicated VLESS.
  start,e:=buildVLESSExecStart(cfg.GetTunnel("vless"),cfg);if e!=nil{t.Fatal(e)}
  native:=service.RenderUnit(&service.Unit{Name:service.TunnelServiceName("vless"),Description:"Rovunet Panel VLESS: vless",ExecStart:start,ExecReload:"/bin/kill -HUP $MAINPID",User:"root",Group:config.SystemGroup,After:"network-online.target",Restart:"always"})
  if e=os.WriteFile("/etc/systemd/system/rovunet-vless.service",[]byte(native),0644);e!=nil{t.Fatal(e)}
  if e=os.Chmod("/etc/systemd/system/rovunet-vless.service",0644);e!=nil{t.Fatal(e)}
  return
 }
 if mode=="traffic"{
  cfg,e:=config.Load();if e!=nil{t.Fatal(e)}
  u:=cfg.GetUser("fixture-finite");if u==nil||u.AccountID!=finiteID||u.SharedLegacyOperation!=operation{t.Fatal("identity not migrated")}
  b:=u.SQLiteMeter
  ctx:=context.Background();k:=quota.Key{Account:u.AccountID,Period:u.PeriodID}
  before,e:=quota.ReadPartitionedLegacy(ctx,b.Directory,cfg.ServerID,b.Store,k,operation);if e!=nil||before.Confirmed!=500||before.Limit!=2*(1<<30){t.Fatal("partition before traffic differs",e)}
  echo,e:=net.Listen("tcp","11.0.0.1:0");if e!=nil{t.Fatal(e)};defer echo.Close()
  go func(){for{c,e:=echo.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
  roots,e:=x509.SystemCertPool();if e!=nil{t.Fatal(e)}
  secret,e:=keys.LoadVLESSSecret(cfg.GetTunnel("vless").VLESS.SecretFile);if e!=nil{t.Fatal(e)}
  id:=keys.VLESSUserID(secret,u.Username,u.Password)
  port:=uint16(echo.Addr().(*net.TCPAddr).Port)
  w,e:=sharedLegacyOpenFixtureWS(roots,cfg.GetTunnel("vless").VLESS.Path);if e!=nil{t.Fatal(e)};defer w.Close()
  if e=w.send(sharedLegacyFixtureVLESSHeader(id,port));e!=nil{t.Fatal(e)}
  op,data,e:=w.frame();if e!=nil||op!=2||!bytes.Equal(data,[]byte{0,0}){t.Fatal("original credential denied",e)}
  payload:=bytes.Repeat([]byte{0x5a},50);if e=w.send(payload);e!=nil{t.Fatal(e)}
  var got []byte
  for len(got)<len(payload){op,data,e=w.frame();if e!=nil||op!=2||len(data)==0{t.Fatal("unexpected data frame",e)};got=append(got,data...)}
  if !bytes.Equal(got,payload){t.Fatal("migrated local echo mismatch")}
  w.Close()
  for i:=0;i<100;i++{
   after,e:=quota.ReadPartitionedLegacy(ctx,b.Directory,cfg.ServerID,b.Store,k,operation)
   if e==nil&&after.Confirmed==600&&after.Pending==0&&after.Sequence>before.Sequence{t.Log("original credential: 100 new bytes settled to original account and period");return}
   time.Sleep(100*time.Millisecond)
  }
  t.Fatal("migrated traffic did not settle to original SQLite authority")
 }
 if mode!="interrupt"{t.Fatal("unknown fixture mode")}
 maintenance,e:=config.LockSharedFrontMaintenance(config.DefaultConfigFile,true);if e!=nil{t.Fatal(e)};defer maintenance()
 unlockOperation,e:=config.LockSharedFrontOperation(config.DefaultConfigFile);if e!=nil{t.Fatal(e)};defer unlockOperation()
 cfg,e:=config.Load();if e!=nil{t.Fatal(e)}
 old,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 next,e:=PlanSharedSubscriptionActivation(cfg,"naive",old);if e!=nil{t.Fatal(e)}
 samples:=[]string{token+".json",token+".windows.json",token+".status.json",token+".windows.status.json"}
 for _,name:=range samples{if st,e:=os.Stat(filepath.Join(SubscriptionDir,"sub",name));e!=nil||!st.Mode().IsRegular(){t.Fatal("legacy fixture sample missing",e)}}
 if e=config.PrepareSharedFrontPublication(cfg,path,"naive",old,next,samples...);e!=nil{t.Fatal(e)}
 if e=config.ApplySharedFrontPublication(cfg.Path(),path,"naive",true);e!=nil{t.Fatal(e)}
}

type sharedLegacyFixtureWS struct{net.Conn;br *bufio.Reader}
func sharedLegacyOpenFixtureWS(roots *x509.CertPool,path string)(*sharedLegacyFixtureWS,error){
 d:=tls.Dialer{Config:&tls.Config{ServerName:"shared-fixture.example.com",RootCAs:roots,MinVersion:tls.VersionTLS12}}
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second);defer cancel()
 c,e:=d.DialContext(ctx,"tcp","127.0.0.1:443");if e!=nil{return nil,e}
 ok:=false;defer func(){if !ok{c.Close()}}()
 _=c.SetDeadline(time.Now().Add(5*time.Second))
 nonce:=make([]byte,16);if _,e=rand.Read(nonce);e!=nil{return nil,e}
 key:=base64.StdEncoding.EncodeToString(nonce)
 if _,e=fmt.Fprintf(c,"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n",path,"shared-fixture.example.com",key);e!=nil{return nil,e}
 br:=bufio.NewReader(c);response,e:=http.ReadResponse(br,nil);if e!=nil{return nil,e}
 if response.StatusCode!=101{return nil,fmt.Errorf("WebSocket upgrade %d",response.StatusCode)}
 digest:=sha1.Sum([]byte(key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
 if response.Header.Get("Sec-WebSocket-Accept")!=base64.StdEncoding.EncodeToString(digest[:]){return nil,fmt.Errorf("invalid WebSocket upgrade proof")}
 ok=true;return &sharedLegacyFixtureWS{c,br},nil
}
func (w *sharedLegacyFixtureWS) send(p []byte)error{
 if len(p)>125{return fmt.Errorf("fixture frame too large")}
 mask:=make([]byte,4);if _,e:=rand.Read(mask);e!=nil{return e}
 frame:=append([]byte{0x82,0x80|byte(len(p))},mask...)
 for i,b:=range p{frame=append(frame,b^mask[i%4])}
 _,e:=w.Write(frame);return e
}
func (w *sharedLegacyFixtureWS) frame()(byte,[]byte,error){
 var h [2]byte;if _,e:=io.ReadFull(w.br,h[:]);e!=nil{return 0,nil,e}
 if h[1]>=126||h[0]&0x80==0{return 0,nil,fmt.Errorf("unexpected fixture WebSocket frame")}
 p:=make([]byte,int(h[1]));_,e:=io.ReadFull(w.br,p)
 return h[0]&15,p,e
}
func sharedLegacyFixtureVLESSHeader(id [16]byte,port uint16)[]byte{
 p:=append([]byte{0},id[:]...)
 p=append(p,0,1);p=binary.BigEndian.AppendUint16(p,port)
 return append(p,1,11,0,0,1)
}
