package handlers

import (
 "bufio"
 "bytes"
 "context"
 "crypto/rand"
 "crypto/sha1"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
 "encoding/base64"
 "encoding/binary"
 "encoding/json"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/netip"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/clientcfg"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/geocountry"
 "github.com/msVPNco/rovunet-panel/internal/keys"
 "github.com/msVPNco/rovunet-panel/internal/network"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/service"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/msVPNco/rovunet-panel/internal/transport"
)

const nativeSystemdFixtureDomain="native-fixture.example.com"
const nativeSystemdFixtureEchoIP="11.0.0.1" // ONLY assigned on loopback of an isolated netns, no external interface or route.

func nativeSystemdFixtureRun(t *testing.T,name string,args ...string){
 t.Helper()
 ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
 if out,e:=exec.CommandContext(ctx,name,args...).CombinedOutput();e!=nil{t.Fatalf("%s %v failed: %v: %s",name,args,e,out)}
}
func nativeSystemdFixtureMust(t *testing.T,e error){t.Helper();if e!=nil{t.Fatal(e)}}
func nativeSystemdFixtureEventually(t *testing.T,what string,fn func()error){
 t.Helper()
 end:=time.Now().Add(25*time.Second)
 var e error
 for time.Now().Before(end){if e=fn();e==nil{return};time.Sleep(200*time.Millisecond)}
 t.Fatalf("%s never succeeded: %v",what,e)
}

// This runs only on the dedicated disposable CI VM. All actual listeners,
// client and destination are inside an externally created, disconnected
// network namespace. The only plan substitutions are the namespace and a
// fixture-issued certificate; no production TLS bypass or allow-private flag.
func TestSharedQuotaNativeSystemdHTTPSFixture(t *testing.T){
 dir:=os.Getenv("ROVUNET_SYSTEMD_FIXTURE")
 if dir==""{t.Skip("requires explicit disposable systemd fixture")}
 if os.Geteuid()!=0||os.Getenv("GITHUB_ACTIONS")!="true"{t.Fatal("requires disposable GitHub runner as root")}
 ns,e:=exec.Command("ip","netns","identify",fmt.Sprint(os.Getpid())).Output();nativeSystemdFixtureMust(t,e)
 if strings.TrimSpace(string(ns))!="rovunet-native-fixture"{t.Fatal("not in isolated network namespace")}
 ifaces,e:=net.Interfaces();nativeSystemdFixtureMust(t,e)
 if len(ifaces)!=1||ifaces[0].Name!="lo"{t.Fatal("fixture network has an external interface")}
 for _,family:=range []string{"-4","-6"}{
  routes,e:=exec.Command("ip",family,"route","show","default").Output();nativeSystemdFixtureMust(t,e)
  if len(bytes.TrimSpace(routes))!=0{t.Fatal("fixture has external default route")}
 }
 candidate:=filepath.Join(config.DefaultBinDir,"rovunet")
 nativeName,frontName:="rovunet-vless.service","rovunet-naive.service"
 nativePath,frontPath:=filepath.Join("/etc/systemd/system",nativeName),filepath.Join("/etc/systemd/system",frontName)
 // Refuse to adopt existing config, executables, account state or units.
 for _,p:=range []string{config.DefaultConfigDir,"/var/lib/rovunet","/var/lib/rovunet-quota","/etc/slipgate","/var/lib/slipgate",nativePath,frontPath}{
  if _,e=os.Lstat(p);!os.IsNotExist(e){t.Fatal("fixture pre-existing state",p)}
 }
 for _,row:=range []struct{name,path string}{{nativeName,nativePath},{frontName,frontPath}}{
  nativeSystemdFixtureMust(t,checkNativeUnit(context.Background(),row.name,row.path,true,true))
 }
 // The script staged the candidate and reviewed engine no-replace.
 for _,p:=range []string{candidate,filepath.Join(config.DefaultBinDir,"caddy-naive")}{
  if st,e:=os.Stat(p);e!=nil||!st.Mode().IsRegular(){t.Fatal("missing staged fixture executable",p,e)}
 }
 ctx:=context.Background()
 nativeSystemdFixtureMust(t,prepareNativeConfig(ctx,config.DefaultConfigDir,nativeConfigInput{nativeSystemdFixtureDomain,nativeSystemdFixtureEchoIP,"fixture@example.com"},func(context.Context,string)([]netip.Addr,error){
  return []netip.Addr{netip.MustParseAddr(nativeSystemdFixtureEchoIP)},nil
 }))
 // Actual CLI creates the sealed SQLite pool and publishes the binding.
 nativeSystemdFixtureRun(t,candidate,"nodes","prepare-empty-pool")
 cfg,e:=config.Load();nativeSystemdFixtureMust(t,e)
 plan,e:=transport.DedicatedNativeServices(cfg);nativeSystemdFixtureMust(t,e)
 for _,p:=range plan.Directories{nativeSystemdFixtureMust(t,nativeDirectory(p,true))}
 // Isolated fixture CA signs the exact hostname. Production still renders
 // ACME contact and uses the system trust store.
 body:=string(plan.Caddyfile)
 original:="tls fixture@example.com"
 if strings.Count(body,original)!=1{t.Fatal("expected a single reviewed public TLS directive")}
 body=strings.Replace(body,original,"tls "+filepath.Join(dir,"leaf.pem")+" "+filepath.Join(dir,"leaf.key"),1)
 nativeSystemdFixtureMust(t,ensureExactNativeFile(exactNativeFile{plan.CaddyPath,[]byte(body),0600},true))
 for _,row:=range []struct{path string;unit *service.Unit}{{nativePath,plan.Native},{frontPath,plan.Front}}{
  text:=strings.Replace(service.RenderUnit(row.unit),"[Service]\n","[Service]\nNetworkNamespacePath=/run/netns/rovunet-native-fixture\n",1)
  nativeSystemdFixtureMust(t,ensureExactNativeFile(exactNativeFile{row.path,[]byte(text),0644},true))
 }
 nativeSystemdFixtureRun(t,"systemctl","daemon-reload")
 for _,row:=range []struct{name,path string}{{nativeName,nativePath},{frontName,frontPath}}{
  nativeSystemdFixtureMust(t,checkNativeUnit(ctx,row.name,row.path,false,false))
 }
 // A real conflicting socket must be refused, without taking it over.
 conflict,e:=net.Listen("tcp","127.0.0.1:2053");nativeSystemdFixtureMust(t,e)
 if network.PortFree(2053,"tcp")==nil||network.ServicePort(2053,"tcp","rovunet-vless")==nil{conflict.Close();t.Fatal("foreign listener accepted")}
 nativeSystemdFixtureMust(t,conflict.Close())
 nativeSystemdFixtureRun(t,"systemctl","start",nativeName)
 nativeSystemdFixtureRun(t,"systemctl","start",frontName)
 b:=config.CanonicalFederationPool(cfg.Path(),cfg.ServerID)
 nativeSystemdFixtureEventually(t,"actual native process and loopback",func()error{
  if e:=verifyNativeMainProcess(ctx,nativeName,cfg,cfg.GetTunnel("vless"),b);e!=nil{return e}
  return verifyNativeLoopback(ctx,nativeName,2053)
 })
 nativeSystemdFixtureEventually(t,"actual pinned HTTPS frontend",func()error{return verifyDedicatedFrontProcess(ctx,frontName,plan.CaddyPath)})
 ca,e:=os.ReadFile(filepath.Join(dir,"ca.pem"));nativeSystemdFixtureMust(t,e)
 roots:=x509.NewCertPool();if !roots.AppendCertsFromPEM(ca){t.Fatal("fixture CA unavailable")}
 nativeSystemdFixtureEventually(t,"HTTPS trust and SNI",func()error{return verifyPublicTLSAt(ctx,"127.0.0.1:443",nativeSystemdFixtureDomain,roots)})
 if e=verifyPublicTLSAt(ctx,"127.0.0.1:443","wrong.example.com",roots);e==nil{t.Fatal("wrong hostname accepted")}
 if e=verifyPublicTLSAt(ctx,"127.0.0.1:443",nativeSystemdFixtureDomain,x509.NewCertPool());e==nil{t.Fatal("untrusted certificate accepted")}
 // The real CLI's readiness code uses system roots. Supply a fixture-only
 // trust file to just this child process (no system trust changes).
 ready:=func(trust string)error{
  c:=exec.Command(candidate,"nodes","ready-local")
  c.Env=append(os.Environ(),"SSL_CERT_FILE="+trust,"SSL_CERT_DIR="+filepath.Join(dir,"empty-roots"))
  out,e:=c.CombinedOutput();if e!=nil{return fmt.Errorf("ready-local: %w: %s",e,out)}
  if strings.TrimSpace(string(out))!="ready"{return fmt.Errorf("unexpected readiness output: %s",out)}
  return nil
 }
 if e=ready(filepath.Join(dir,"empty.pem"));e==nil{t.Fatal("untrusted real readiness accepted")}
 nativeSystemdFixtureMust(t,ready(filepath.Join(dir,"ca.pem")))
 // Before the first grant neither an arbitrary identity nor an ordinary
 // account may use the listener. Populate the strict store using the same
 // finite period contract as node provisioning.
 echo,e:=net.Listen("tcp",nativeSystemdFixtureEchoIP+":0");nativeSystemdFixtureMust(t,e);defer echo.Close()
 go func(){for{c,e:=echo.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 port:=uint16(echo.Addr().(*net.TCPAddr).Port)
 path:=cfg.GetTunnel("vless").VLESS.Path
 secret,e:=keys.LoadVLESSSecret(cfg.GetTunnel("vless").VLESS.SecretFile);nativeSystemdFixtureMust(t,e)
 if os.Getenv("ROVUNET_SYSTEMD_FIXTURE_MODE")=="agent"{
  nativeSystemdFixtureRealAgent(t,dir,candidate,cfg,b,roots,path,secret,port)
  return
 }
 u:=config.UserConfig{Username:"fixture-grant",Password:"fixture-password",AccountID:config.NewID(),PeriodID:config.NewID(),FederationGrant:config.NewID(),QuotaGB:1,SQLiteMeter:&b,ExpiresAt:time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
 id:=keys.VLESSUserID(secret,u.Username,u.Password)
 nativeSystemdDeniedFixtureVLESS(t,roots,path,id,port)
 store,e:=quota.Open(ctx,b.Directory,cfg.ServerID,b.Store);nativeSystemdFixtureMust(t,e);defer store.Close()
 k:=quota.Key{Account:u.AccountID,Period:u.PeriodID}
 exp,e:=time.Parse(time.RFC3339,u.ExpiresAt);nativeSystemdFixtureMust(t,e)
 nativeSystemdFixtureMust(t,store.NewFederatedPeriod(ctx,k,u.QuotaBytes(),exp.Unix()))
 cfg,e=config.Load();nativeSystemdFixtureMust(t,e)
 ordinary:=config.UserConfig{Username:"fixture-ordinary",Password:"ordinary-password"}
 cfg.Users=[]config.UserConfig{u,ordinary}
 nativeSystemdFixtureMust(t,cfg.Save())
 nativeSystemdFixtureRun(t,"systemctl","reload",nativeName)
 // The polling/reload path is asynchronous; wait for admission using a
 // zero-data connection, which must not debit payload.
 nativeSystemdFixtureEventually(t,"first grant admission",func()error{
  w,e:=nativeSystemdOpenFixtureWS(roots,path);if e!=nil{return e};defer w.Close()
  if e=w.send(nativeSystemdFixtureVLESSHeader(id,port));e!=nil{return e}
  op,p,e:=w.frame();if e!=nil{return e}
  if op!=2||!bytes.Equal(p,[]byte{0,0}){return fmt.Errorf("first grant not admitted")}
  return nil
 })
 nativeSystemdDeniedFixtureVLESS(t,roots,path,keys.VLESSUserID(secret,ordinary.Username,ordinary.Password),port)
 w,e:=nativeSystemdOpenFixtureWS(roots,path);nativeSystemdFixtureMust(t,e);defer w.Close()
 nativeSystemdFixtureMust(t,w.send(nativeSystemdFixtureVLESSHeader(id,port)))
 op,p,e:=w.frame();nativeSystemdFixtureMust(t,e)
 if op!=2||!bytes.Equal(p,[]byte{0,0}){t.Fatal("VLESS response header missing")}
 payload:=bytes.Repeat([]byte{0x5a},50);nativeSystemdFixtureMust(t,w.send(payload))
 var got []byte
 for len(got)<len(payload){op,p,e=w.frame();nativeSystemdFixtureMust(t,e);if op!=2||len(p)==0{t.Fatal("unexpected data frame")};got=append(got,p...)}
 if !bytes.Equal(got,payload){t.Fatal("HTTPS WebSocket echo mismatch")}
 w.Close()
 nativeSystemdFixtureEventually(t,"exact 100-byte SQLite settlement",func()error{
  a,e:=store.Read(ctx,k);if e!=nil{return e}
  if a.Confirmed!=100||a.Pending!=0{return fmt.Errorf("confirmed=%d pending=%d",a.Confirmed,a.Pending)}
  return nil
 })
 // Preserve actual MainPID identity during operation; after stopping the
 // native unit the real gate must fail, even though Caddy remains active.
 cfg.Users=[]config.UserConfig{u};nativeSystemdFixtureMust(t,cfg.Save())
 nativeSystemdFixtureMust(t,ready(filepath.Join(dir,"ca.pem")))
 nativeSystemdFixtureRun(t,"systemctl","stop",nativeName)
 if e=ready(filepath.Join(dir,"ca.pem"));e==nil{t.Fatal("stopped native service reported ready")}
 t.Log("actual systemd MainPID/exe, trusted HTTPS WebSocket first grant, denied unmetered user, confirmed 100 bytes, stopped-node readiness refusal")
}


 // Full real onboarding of an already-ready strict node. The same test VM
 // deliberately stands in for coordinator and node, but the only control
 // transport between their private ledgers is actual OpenSSH and the
 // production signed agent (not a stub or injected transport).
func nativeSystemdFixtureRealAgent(t *testing.T,dir,candidate string,cfg *config.Config,b config.SQLiteBinding,roots *x509.CertPool,path string,secret []byte,port uint16){
 t.Helper()
 ctx:=context.Background()
 if len(cfg.Users)!=0||len(cfg.Archived)!=0{t.Fatal("expected a fresh dedicated pool")}
 nativeSystemdFixtureMust(t,geocountry.Save(cfg.Path(),geocountry.State{Version:1,ServerID:cfg.ServerID,Country:"DE",Source:"manual",Checked:time.Now()}))
 manager,e:=os.MkdirTemp("/tmp","rovunet-real-agent-manager-");nativeSystemdFixtureMust(t,e);defer os.RemoveAll(manager)
 run:=func(args ...string){t.Helper();nativeSystemdFixtureRun(t,candidate,append([]string{"nodes","--dir",manager},args...)...)}
 fail:=func(args ...string){
  t.Helper()
  c,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
  if e:=exec.CommandContext(c,candidate,append([]string{"nodes","--dir",manager},args...)...).Run();e==nil||c.Err()!=nil{t.Fatal("expected genuine command refusal, not timeout")}
 }
 readLedger:=func()*sharedquota.Ledger{
  t.Helper()
  raw,e:=os.ReadFile(filepath.Join(manager,"ledger.json"));nativeSystemdFixtureMust(t,e)
  var l sharedquota.Ledger
  nativeSystemdFixtureMust(t,json.Unmarshal(raw,&l));nativeSystemdFixtureMust(t,l.Validate())
  if len(l.Accounts)!=1{t.Fatal("account identity count changed")}
  return &l
 }
 run("init")
 run("create","--name","existing-fixture-account","--gb","3","--days","2","--all-nodes","--chunk-gb","1")
 l:=readLedger()
 before:=l.Accounts[0]
 if len(l.Nodes)!=0||len(before.Grants)!=0||before.AvailableGB()!=3{t.Fatal("account not initially empty")}
 token,account:=before.Token,before.ID
 // Real loopback HTTP feed: keep the exact URL for the entire lifecycle.
 server:=exec.Command(candidate,"nodes","--dir",manager,"serve","--listen","127.0.0.1:17896")
 nativeSystemdFixtureMust(t,server.Start());defer func(){_ = server.Process.Kill();_ = server.Wait()}()
 client:=&http.Client{Timeout:3*time.Second,Transport:&http.Transport{}}
 defer client.CloseIdleConnections()
 get:=func(suffix string)([]byte,error){
  response,e:=client.Get("http://127.0.0.1:17896/sub/"+token+suffix)
  if e!=nil{return nil,e};defer response.Body.Close()
  if response.StatusCode!=200||response.Header.Get("Cache-Control")!="no-store"||response.Header.Get("X-Content-Type-Options")!="nosniff"{return nil,fmt.Errorf("feed response status/headers invalid")}
  return io.ReadAll(io.LimitReader(response.Body,sharedquota.MaxWire+1))
 }
 feed:=func(suffix string)federation.Feed{
  t.Helper()
  raw,e:=get(suffix);nativeSystemdFixtureMust(t,e)
  var f federation.Feed;nativeSystemdFixtureMust(t,json.Unmarshal(raw,&f))
  if f.Items==nil||f.Name!=before.Name{t.Fatal("fixed subscription contract changed")}
  return f
 }
 status:=func(want int64){
  t.Helper()
  for _,suffix:=range []string{".status.json",".windows.status.json"}{
   raw,e:=get(suffix);nativeSystemdFixtureMust(t,e)
   var s sharedquota.Status;nativeSystemdFixtureMust(t,json.Unmarshal(raw,&s))
   if s.Account!=account||s.Period!=before.Period||s.Limit!=3*sharedquota.GiB||s.Used!=want||s.Expires!=time.Unix(before.Expires,0).UTC().Format(time.RFC3339){t.Fatal("subscription account/period/quota/usage/expiry changed")}
  }
 }
 nativeSystemdFixtureEventually(t,"initial coordinator HTTP",func()error{_,e:=get(".json");return e})
 if len(feed(".json").Items)!=0||len(feed(".windows.json").Items)!=0{t.Fatal("unregistered node published")}
 status(0)
 // The expected hash is computed from the independently staged build,
 // not from an unverified response supplied over SSH.
 source:=os.Getenv("ROVUNET_FIXTURE_CANDIDATE");if source==""||source==candidate{t.Fatal("missing independent staged artifact")}
 raw,e:=os.ReadFile(source);nativeSystemdFixtureMust(t,e);sum:=sha256.Sum256(raw)
 driver:=os.Getenv("ROVUNET_FIXTURE_PTY")
 if driver==""{t.Fatal("missing terminal driver")}
 onboard:=func(mode,pinFile string){
  t.Helper();pin,e:=os.ReadFile(filepath.Join(dir,pinFile));nativeSystemdFixtureMust(t,e)
  nativeSystemdFixtureRun(t,"python3",driver,mode,filepath.Join(dir,"password"),candidate,"nodes","--dir",manager,"onboard-ready","--ip",nativeSystemdFixtureEchoIP,"--fingerprint",strings.TrimSpace(string(pin)),"--sha256",fmt.Sprintf("%x",sum))
 }
 onboard("reject","wrong_fingerprint")
 if len(readLedger().Nodes)!=0{t.Fatal("wrong pin committed membership")}
 onboard("accept","fingerprint")
 // The disposable password is no longer needed by the coordinator. All
 // subsequent operations are production key-only and host-key pinned.
 fixturePassword,e:=os.ReadFile(filepath.Join(dir,"password"));nativeSystemdFixtureMust(t,e)
 fixturePassword=bytes.TrimSpace(fixturePassword)
 for _,root:=range []string{manager,filepath.Join("/var/lib/rovunet-quota","federation-node"),cfg.Path()}{
  nativeSystemdFixtureMust(t,filepath.WalkDir(root,func(p string,d os.DirEntry,e error)error{
   if e!=nil{return e};if d.IsDir(){return nil};if !d.Type().IsRegular(){return fmt.Errorf("unexpected nonregular fixture state")}
   raw,e:=os.ReadFile(p);if e!=nil{return e};if bytes.Contains(raw,fixturePassword){return fmt.Errorf("one-time password persisted in application state")};return nil
  }))
 }
 clear(fixturePassword)
 nativeSystemdFixtureMust(t,os.Remove(filepath.Join(dir,"password")))
 run("verify-ready","--node",cfg.ServerID)
 run("sync")
 l=readLedger();a:=l.Account(account)
 if len(l.Nodes)!=1||!l.Nodes[0].Ready(time.Now())||a==nil||len(a.Grants)!=1||a.Grants[0].State!="active"||a.Grants[0].Last==nil||a.Grants[0].Last.Country!="DE"||a.AvailableGB()!=2{t.Fatal("signed node/grant/country not committed")}
 grant:=a.Grants[0].Grant.ID
 current,e:=config.Load();nativeSystemdFixtureMust(t,e)
 if len(current.Users)!=1||current.Users[0].FederationGrant!=grant{t.Fatal("actual remote credential missing or duplicated")}
 u:=current.Users[0];id:=keys.VLESSUserID(secret,u.Username,u.Password)
 var linkID string
 for _,suffix:=range []string{".json",".windows.json"}{
  f:=feed(suffix)
  if len(f.Items)!=1{t.Fatal("expected one strict native profile")}
  // Subscriptions use the actual v33 Rovunet portable format, not the
  // separate standard vless:// export shown by the CLI.
  link:=f.Items[0].Link
  if !strings.HasPrefix(link,"rovunet://"){t.Fatal("unexpected subscription profile format")}
  decoded,e:=base64.StdEncoding.DecodeString(strings.TrimPrefix(link,"rovunet://"));if e!=nil{t.Fatal("invalid portable profile encoding")}
  fields:=strings.Split(string(decoded),"|")
  if len(fields)!=clientcfg.TotalFieldsV33||fields[clientcfg.FVersion]!="33"||fields[clientcfg.FTunnelType]!="vless"{t.Fatal("unexpected portable VLESS profile schema")}
  publishedID,e:=keys.ParseUUID(fields[clientcfg.FVlessUUID]);if e!=nil||publishedID!=id{t.Fatal("published UUID does not match live credential")}
  if fields[clientcfg.FDomain]!=nativeSystemdFixtureDomain||fields[clientcfg.FCdnIP]!=nativeSystemdFixtureDomain||fields[clientcfg.FCdnPort]!="443"||fields[clientcfg.FVlessSecurity]!="tls"||fields[clientcfg.FVlessTransport]!="ws"||fields[clientcfg.FVlessWsPath]!=path{t.Fatal("published VLESS TLS endpoint differs from live service")}
  credsRaw,e:=base64.StdEncoding.DecodeString(fields[clientcfg.FCredentialsV33]);if e!=nil{t.Fatal("invalid portable credential extension")}
  var creds map[string]string;if json.Unmarshal(credsRaw,&creds)!=nil||len(creds)!=4{t.Fatal("invalid portable credential extension")}
  for _,k:=range []string{"socksUser","socksPass","sshUser","sshPass"}{if v,ok:=creds[k];!ok||v!=""{t.Fatal("VLESS profile disclosed a non-VLESS credential")}}
  id=publishedID
  if linkID==""{linkID=f.Items[0].ID}
 }
 // Exercise the credential taken from the actual signed feed, then compare
 // the receipt and HTTP status to the durable native SQLite counter.
 nativeSystemdFixtureEventually(t,"agent-created grant admission",func()error{
  w,e:=nativeSystemdOpenFixtureWS(roots,path);if e!=nil{return e};defer w.Close()
  if e=w.send(nativeSystemdFixtureVLESSHeader(id,port));e!=nil{return e}
  op,p,e:=w.frame();if e!=nil{return e};if op!=2||!bytes.Equal(p,[]byte{0,0}){return fmt.Errorf("grant not yet admitted")};return nil
 })
 w,e:=nativeSystemdOpenFixtureWS(roots,path);nativeSystemdFixtureMust(t,e);defer w.Close()
 nativeSystemdFixtureMust(t,w.send(nativeSystemdFixtureVLESSHeader(id,port)))
 op,p,e:=w.frame();nativeSystemdFixtureMust(t,e);if op!=2||!bytes.Equal(p,[]byte{0,0}){t.Fatal("VLESS response header missing")}
 payload:=bytes.Repeat([]byte{0x71},50);nativeSystemdFixtureMust(t,w.send(payload))
 var got []byte
 for len(got)<len(payload){op,p,e=w.frame();nativeSystemdFixtureMust(t,e);if op!=2||len(p)==0{t.Fatal("invalid echo frame")};got=append(got,p...)}
 if !bytes.Equal(got,payload){t.Fatal("agent-created credential HTTPS echo mismatch")}
 w.Close()
 meter,e:=quota.Open(ctx,b.Directory,cfg.ServerID,b.Store);nativeSystemdFixtureMust(t,e);defer meter.Close()
 k:=quota.Key{Account:u.AccountID,Period:u.PeriodID}
 nativeSystemdFixtureEventually(t,"actual grant byte settlement",func()error{m,e:=meter.Read(ctx,k);if e!=nil{return e};if m.Confirmed!=100||m.Pending!=0{return fmt.Errorf("usage not settled")};return nil})
 run("sync");status(100)
 // Actual loss of readiness hides the profile while escrow remains intact.
 nativeSystemdFixtureRun(t,"systemctl","stop","rovunet-vless.service")
 fail("sync")
 if len(feed(".json").Items)!=0||len(feed(".windows.json").Items)!=0{t.Fatal("unhealthy node leaked into subscription")}
 if a=readLedger().Account(account);a==nil||a.AvailableGB()!=2||a.Confirmed()!=100{t.Fatal("outage reclaimed reservation or usage")}
 nativeSystemdFixtureRun(t,"systemctl","start","rovunet-vless.service")
 nativeSystemdFixtureEventually(t,"actual SSH readiness after restart",func()error{
  c,cancel:=context.WithTimeout(ctx,8*time.Second);defer cancel()
  return exec.CommandContext(c,candidate,"nodes","--dir",manager,"verify-ready","--node",cfg.ServerID).Run()
 })
 run("sync")
 if f:=feed(".json");len(f.Items)!=1||f.Items[0].ID!=linkID{t.Fatal("recovered grant profile identity changed")}
 // Retiring removes the route before final receipt; only signed close can
 // settle it. Check the same HTTP token and actual old credential denial.
 run("remove","--node",cfg.ServerID)
 if len(feed(".json").Items)!=0||len(feed(".windows.json").Items)!=0{t.Fatal("retired node still advertised")}
 run("sync")
 l=readLedger();a=l.Account(account)
 if !l.Nodes[0].Retired||a==nil||len(a.Grants)!=1||a.Grants[0].State!="closed"||a.Grants[0].Last==nil||a.Grants[0].Last.Confirmed!=100||a.AvailableGB()!=2||a.Confirmed()!=100{t.Fatal("signed close receipt or accounting invalid")}
 status(100)
 nativeSystemdFixtureEventually(t,"closed credential explicitly denied",func()error{
  w,e:=nativeSystemdOpenFixtureWS(roots,path);if e!=nil{return e};defer w.Close()
  if e=w.send(nativeSystemdFixtureVLESSHeader(id,port));e!=nil{return e}
  op,p,e:=w.frame();if e!=nil{return e};if op!=8||len(p)<2||binary.BigEndian.Uint16(p)!=1008{return fmt.Errorf("expected explicit policy refusal")};return nil
 })
 t.Log("actual terminal one-password onboarding, rejected host pin, real key-only signed agent, fixed HTTP feed, 100-byte TLS traffic, outage recovery and retirement/closure")
}

type nativeSystemdFixtureWS struct{net.Conn;br *bufio.Reader}
func nativeSystemdOpenFixtureWS(roots *x509.CertPool,path string)(*nativeSystemdFixtureWS,error){
 d:=tls.Dialer{Config:&tls.Config{ServerName:nativeSystemdFixtureDomain,RootCAs:roots,MinVersion:tls.VersionTLS12}}
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second);defer cancel()
 c,e:=d.DialContext(ctx,"tcp","127.0.0.1:443");if e!=nil{return nil,e}
 ok:=false;defer func(){if !ok{c.Close()}}()
 _=c.SetDeadline(time.Now().Add(5*time.Second))
 nonce:=make([]byte,16);if _,e=rand.Read(nonce);e!=nil{return nil,e}
 key:=base64.StdEncoding.EncodeToString(nonce)
 if _,e=fmt.Fprintf(c,"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n",path,nativeSystemdFixtureDomain,key);e!=nil{return nil,e}
 br:=bufio.NewReader(c);response,e:=http.ReadResponse(br,nil);if e!=nil{return nil,e}
 if response.StatusCode!=101{return nil,fmt.Errorf("WebSocket upgrade %d",response.StatusCode)}
 digest:=sha1.Sum([]byte(key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
 if response.Header.Get("Sec-WebSocket-Accept")!=base64.StdEncoding.EncodeToString(digest[:]){return nil,fmt.Errorf("invalid WebSocket upgrade proof")}
 ok=true;return &nativeSystemdFixtureWS{c,br},nil
}
func (w *nativeSystemdFixtureWS) send(p []byte)error{
 if len(p)>125{return fmt.Errorf("fixture frame too large")}
 mask:=make([]byte,4);if _,e:=rand.Read(mask);e!=nil{return e}
 frame:=append([]byte{0x82,0x80|byte(len(p))},mask...)
 for i,b:=range p{frame=append(frame,b^mask[i%4])}
 _,e:=w.Write(frame);return e
}
func (w *nativeSystemdFixtureWS) frame()(byte,[]byte,error){
 var h [2]byte;if _,e:=io.ReadFull(w.br,h[:]);e!=nil{return 0,nil,e}
 if h[1]>=126||h[0]&0x80==0{return 0,nil,fmt.Errorf("unexpected fixture WebSocket frame")}
 p:=make([]byte,int(h[1]));_,e:=io.ReadFull(w.br,p)
 return h[0]&15,p,e
}
func nativeSystemdFixtureVLESSHeader(id [16]byte,port uint16)[]byte{
 p:=append([]byte{0},id[:]...)
 p=append(p,0,1);p=binary.BigEndian.AppendUint16(p,port)
 return append(p,1,11,0,0,1)
}
func nativeSystemdDeniedFixtureVLESS(t *testing.T,roots *x509.CertPool,path string,id [16]byte,port uint16){
 t.Helper();w,e:=nativeSystemdOpenFixtureWS(roots,path);nativeSystemdFixtureMust(t,e);defer w.Close()
 nativeSystemdFixtureMust(t,w.send(nativeSystemdFixtureVLESSHeader(id,port)))
 op,p,e:=w.frame();nativeSystemdFixtureMust(t,e)
 if op!=8||len(p)<2||binary.BigEndian.Uint16(p)!=1008{t.Fatal("expected explicit policy refusal, not a network failure")}
}
