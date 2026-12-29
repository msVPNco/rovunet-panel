package handlers

import (
 "bytes"
 "context"
 "crypto/tls"
 "crypto/x509"
 "encoding/json"
 "errors"
 "io"
 "net"
 "os"
 "os/exec"
 "path/filepath"
 "reflect"
 "strconv"
 "strings"
 "syscall"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/binary"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/network"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "github.com/msVPNco/rovunet-panel/internal/service"
 "github.com/msVPNco/rovunet-panel/internal/system"
 "github.com/msVPNco/rovunet-panel/internal/transport"
 "golang.org/x/sys/unix"
)

type exactNativeFile struct{Path string; Body []byte; Mode os.FileMode}
type nativeServiceReceipt struct{Version int;Server,Phase string;Files map[string]string;Directories []string}

func nativeServiceState(path,server string,files []exactNativeFile,dirs []string)(nativeServiceReceipt,bool,error){
 want:=nativeServiceReceipt{Version:1,Server:server,Phase:"planned",Files:map[string]string{},Directories:dirs}
 for _,f:=range files{want.Files[f.Path]=nativeSecretDigest(f.Body)}
 raw,e:=nativePrivateFile(path,16384)
 if os.IsNotExist(e){
  for _,f:=range files{if _,e=os.Lstat(f.Path);!os.IsNotExist(e){return want,false,errors.New("existing service file has no bootstrap receipt; retained")}}
  for _,dir:=range dirs{if _,e=os.Lstat(dir);!os.IsNotExist(e){return want,false,errors.New("existing service directory has no bootstrap receipt; retained")}}
  return want,false,nil
 }
 if e!=nil{return want,false,e}
 var got nativeServiceReceipt
 if json.Unmarshal(raw,&got)!=nil||got.Version!=1||got.Server!=server||!reflect.DeepEqual(got.Files,want.Files)||!reflect.DeepEqual(got.Directories,dirs)||(got.Phase!="planned"&&got.Phase!="installed"&&got.Phase!="started"){
  return want,false,errors.New("dedicated service receipt mismatch; no replacement")
 }
 return got,true,nil
}
func persistNativeServiceState(path string,r nativeServiceReceipt)error{
 raw,e:=json.Marshal(r);if e!=nil{return e}
 return safefile.Write(path,raw,0600)
}
func nativeDirectory(dir string,mayCreate bool)error{
 if _,e:=os.Lstat(dir);os.IsNotExist(e){
  if !mayCreate{return errors.New("published service directory missing; recover existing state")}
  if e=nativeSafeLineage(filepath.Dir(dir));e!=nil{return e}
  if e=os.Mkdir(dir,0700);e!=nil{return e}
  if e=safefile.SyncDir(filepath.Dir(dir));e!=nil{return e}
 }else if e!=nil{return e}
 if e:=nativeSafeLineage(dir);e!=nil{return e}
 st,e:=os.Lstat(dir);if e!=nil{return e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||st.Mode().Perm()!=0700{return errors.New("dedicated service directory is not private; retained")}
 return nil
}
func exactNativeRead(f exactNativeFile)error{
 if e:=nativeSafeLineage(filepath.Dir(f.Path));e!=nil{return e}
 fd,e:=os.OpenFile(f.Path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return e};defer fd.Close()
 st,e:=fd.Stat();if e!=nil{return e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||!st.Mode().IsRegular()||st.Mode().Perm()!=f.Mode||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1||st.Size()!=int64(len(f.Body)){return errors.New("existing service file metadata differs; retained")}
 raw,e:=io.ReadAll(io.LimitReader(fd,int64(len(f.Body))+1));if e!=nil{return e}
 if !bytes.Equal(raw,f.Body){return errors.New("existing service file content differs; retained")}
 return nil
}
func ensureExactNativeFile(f exactNativeFile,mayCreate bool)error{
 if _,e:=os.Lstat(f.Path);e==nil{return exactNativeRead(f)}else if !os.IsNotExist(e){return e}
 if !mayCreate{return errors.New("published service file missing; recover existing state")}
 if e:=nativeSafeLineage(filepath.Dir(f.Path));e!=nil{return e}
 tmp,e:=os.CreateTemp(filepath.Dir(f.Path),".rovunet-native-unit-");if e!=nil{return e}
 name:=tmp.Name();defer os.Remove(name);defer tmp.Close()
 if e=tmp.Chmod(f.Mode);e!=nil{return e}
 if _,e=tmp.Write(f.Body);e!=nil{return e}
 if e=tmp.Sync();e!=nil{return e}
 if e=tmp.Close();e!=nil{return e}
 if e=unix.Renameat2(unix.AT_FDCWD,name,unix.AT_FDCWD,f.Path,unix.RENAME_NOREPLACE);e!=nil{return e}
 if e=safefile.SyncDir(filepath.Dir(f.Path));e!=nil{return e}
 return exactNativeRead(f)
}
func nativeSystemctl(ctx context.Context,args ...string)error{
 c,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
 if e:=exec.CommandContext(c,"systemctl",args...).Run();e!=nil{return errors.New("dedicated systemd operation failed")}
 return nil
}
func nativeUnitIdentity(raw,unit,path string,allowMissing,requireMissing bool)error{
 m:=map[string]string{}
 for _,line:=range strings.Split(strings.TrimSpace(raw),"\n"){
  key,val,ok:=strings.Cut(line,"=");if !ok{return errors.New("unverified systemd unit identity")}
  if _,dupe:=m[key];dupe{return errors.New("duplicate systemd property")}
  m[key]=val
 }
 for _,key:=range []string{"Id","LoadState","FragmentPath","DropInPaths"}{if _,ok:=m[key];!ok{return errors.New("missing systemd identity property")}}
 if m["Id"]!=unit||m["DropInPaths"]!=""{return errors.New("foreign or overridden systemd unit")}
 if allowMissing&&m["LoadState"]=="not-found"&&m["FragmentPath"]==""{return nil}
 if requireMissing{return errors.New("pre-existing systemd unit; retained")}
 if m["LoadState"]!="loaded"||m["FragmentPath"]!=path{return errors.New("foreign or masked systemd unit")}
 return nil
}
func checkNativeUnit(ctx context.Context,unit,path string,allowMissing,requireMissing bool)error{
 c,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 raw,e:=exec.CommandContext(c,"systemctl","show",unit,"--property=Id","--property=LoadState","--property=FragmentPath","--property=DropInPaths").Output()
 if e!=nil&&(!allowMissing||!strings.Contains(string(raw),"LoadState=not-found\n")){return errors.New("systemd unit identity unavailable")}
 return nativeUnitIdentity(string(raw),unit,path,allowMissing,requireMissing)
}
func validateNativeCaddy(ctx context.Context,body []byte)error{
 dir,e:=os.MkdirTemp(config.DefaultConfigDir,".native-caddy-check-");if e!=nil{return e};defer os.RemoveAll(dir)
 path:=filepath.Join(dir,"Caddyfile");if e=safefile.Write(path,body,0600);e!=nil{return e}
 c,cancel:=context.WithTimeout(ctx,45*time.Second);defer cancel()
 cmd:=exec.CommandContext(c,filepath.Join(config.DefaultBinDir,"caddy-naive"),"validate","--config",path,"--adapter","caddyfile")
 cmd.Env=append(os.Environ(),"XDG_DATA_HOME="+dir,"XDG_CONFIG_HOME="+dir)
 if e=cmd.Run();e!=nil{return errors.New("reviewed Caddy rejected dedicated configuration")}
 return nil
}

// StartNativeFederationServices is a local, explicit fresh-node operation.
// The caller holds the node-state lock. It installs exact files and starts
// only its own units, never restarts a previously healthy or stopped unit on
// committed retry. Public TLS readiness is checked separately.
func StartNativeFederationServices(ctx context.Context)error{
 if e:=PrepareNativeFederationEngine(ctx);e!=nil{return e}
 self,e:=config.SelfPath();if e!=nil{return e}
 if self!=filepath.Join(config.DefaultBinDir,"rovunet"){return errors.New("installed trusted panel executable required")}
 running,e:=os.Executable();if e!=nil{return e}
 installed,e:=os.Stat(self);if e!=nil{return e}
 actual,e:=os.Stat(running);if e!=nil||!os.SameFile(installed,actual){return errors.New("running executable differs from installed candidate")}
 cfg,e:=config.Load();if e!=nil{return e}
 plan,e:=transport.DedicatedNativeServices(cfg);if e!=nil{return e}
 const systemd="/etc/systemd/system"
 nativeName,frontName:=plan.Native.Name+".service",plan.Front.Name+".service"
 nativePath,frontPath:=filepath.Join(systemd,nativeName),filepath.Join(systemd,frontName)
 files:=[]exactNativeFile{{plan.CaddyPath,plan.Caddyfile,0600},{nativePath,[]byte(service.RenderUnit(plan.Native)),0644},{frontPath,[]byte(service.RenderUnit(plan.Front)),0644}}
 receipt:=filepath.Join(config.DefaultConfigDir,".federation-native-services.json")
 state,existing,e:=nativeServiceState(receipt,cfg.ServerID,files,plan.Directories);if e!=nil{return e}
 // Unknown units, drop-ins and sockets are refused before any publication.
 for _,row:=range []struct{name,path string}{{nativeName,nativePath},{frontName,frontPath}}{
  if e=checkNativeUnit(ctx,row.name,row.path,state.Phase=="planned",!existing);e!=nil{return e}
 }
 for _,port:=range []struct{n int;name string}{{2053,plan.Native.Name},{80,plan.Front.Name},{443,plan.Front.Name}}{
  if !existing{e=network.PortFree(port.n,"tcp")}else{e=network.ServicePort(port.n,"tcp",port.name)}
  if e!=nil{return e}
 }
 if e=cfg.VerifyCurrentSnapshot();e!=nil{return e}
 if !existing{
  if e=validateNativeCaddy(ctx,plan.Caddyfile);e!=nil{return e}
  if e=persistNativeServiceState(receipt,state);e!=nil{return e}
 }
 for _,dir:=range plan.Directories{if e=nativeDirectory(dir,state.Phase=="planned");e!=nil{return e}}
 for _,file:=range files{if e=ensureExactNativeFile(file,state.Phase=="planned");e!=nil{return e}}
 if state.Phase=="planned"{
  if e=system.EnsureUser();e!=nil{return e}
  if e=nativeSystemctl(ctx,"daemon-reload");e!=nil{return e}
  state.Phase="installed";if e=persistNativeServiceState(receipt,state);e!=nil{return e}
 }
 for _,row:=range []struct{name,path string}{{nativeName,nativePath},{frontName,frontPath}}{
  if e=checkNativeUnit(ctx,row.name,row.path,false,false);e!=nil{return e}
 }
 if state.Phase=="installed"{
  if e=cfg.VerifyCurrentSnapshot();e!=nil{return e}
  // Only public HTTPS/ACME ports are opened; native 2053 stays loopback.
  for _,port:=range []int{80,443}{if e=network.AllowPort(port,"tcp");e!=nil{return e}}
  for _,unit:=range []string{nativeName,frontName}{
   if nativeSystemctl(ctx,"is-enabled","--quiet",unit)!=nil{
    if e=nativeSystemctl(ctx,"enable",unit);e!=nil{return e}
   }
   if nativeSystemctl(ctx,"is-active","--quiet",unit)==nil{continue}
   if e=nativeSystemctl(ctx,"start",unit);e!=nil{return e}
  }
 }
 b:=config.CanonicalFederationPool(cfg.Path(),cfg.ServerID)
 // Type=simple can report active before the actual listeners bind.
 // Allow only a bounded, read-only wait on newly activated units. An
 // already committed stopped service remains a hard failure, not a restart.
 verify:=func(proofCtx context.Context)error{
  for _,unit:=range []string{nativeName,frontName}{if e:=nativeSystemctl(proofCtx,"is-active","--quiet",unit);e!=nil{return errors.New("dedicated service not active; committed units are not restarted automatically")}}
  if e:=verifyNativeMainProcess(proofCtx,nativeName,cfg,cfg.GetTunnel("vless"),b);e!=nil{return e}
  if e:=verifyNativeLoopback(proofCtx,plan.Native.Name,2053);e!=nil{return e}
  return verifyDedicatedFrontProcess(proofCtx,frontName,plan.CaddyPath)
 }
 if state.Phase=="started"{e=verify(ctx)}else{e=waitNativeActivation(ctx,25*time.Second,250*time.Millisecond,verify)}
 if e!=nil{return e}
 if state.Phase!="started"{state.Phase="started";if e=persistNativeServiceState(receipt,state);e!=nil{return e}}
 return nil
}

func verifyNativeLoopback(ctx context.Context,unit string,port int)error{
 if e:=network.ServicePort(port,"tcp",strings.TrimSuffix(unit,".service"));e!=nil{return e}
 c,e:=(&net.Dialer{Timeout:3*time.Second}).DialContext(ctx,"tcp",net.JoinHostPort("127.0.0.1",strconv.Itoa(port)))
 if e!=nil{return errors.New("native loopback listener unavailable")}
 return c.Close()
}

// A valid public certificate on a foreign endpoint is not sufficient. Check
// the pinned runtime and exact systemd main process before accepting TLS.
func verifyDedicatedFrontProcess(ctx context.Context,unit,path string)error{
 c,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 bin:=filepath.Join(config.DefaultBinDir,"caddy-naive")
 if e:=binary.VerifyDedicatedNaiveRuntimeFile(bin);e!=nil{return e}
 pidForUnit:=func()(string,error){
  raw,e:=exec.CommandContext(c,"systemctl","show","--property=MainPID","--value",unit).Output()
  if e!=nil{return "",e}
  p:=strings.TrimSpace(string(raw));pid,e:=strconv.ParseUint(p,10,32)
  if e!=nil||pid<=1||strconv.FormatUint(pid,10)!=p{return "",errors.New("front has no main process")}
  return p,nil
 }
 pid,e:=pidForUnit();if e!=nil{return errors.New("dedicated front process unavailable")}
 proc:=filepath.Join("/proc",pid)
 expected,e:=os.Stat(bin);if e!=nil{return e}
 actual,e:=os.Stat(filepath.Join(proc,"exe"));if e!=nil||!os.SameFile(expected,actual){return errors.New("front executable differs from pinned runtime")}
 raw,e:=os.ReadFile(filepath.Join(proc,"cmdline"))
 if e!=nil||!bytes.Equal(raw,[]byte(strings.Join([]string{bin,"run","--config",path,"--adapter","caddyfile",""},"\x00"))){return errors.New("front service arguments differ")}
 for _,port:=range []int{80,443}{if e=network.ServicePort(port,"tcp",strings.TrimSuffix(unit,".service"));e!=nil{return e}}
 // ServicePort also accepts a free port; require an actual listener.
 socket,e:=(&net.Dialer{Timeout:3*time.Second}).DialContext(c,"tcp","127.0.0.1:443")
 if e!=nil{return errors.New("dedicated front listener unavailable")}
 if e=socket.Close();e!=nil{return e}
 after,e:=pidForUnit();if e!=nil||after!=pid{return errors.New("front main process changed")}
 return nil
}

// Production uses only the system trust store. The injectable roots/address
// are used by an isolated genuine TLS handshake test, not a bypass option.
func verifyPublicTLSAt(ctx context.Context,address,hostname string,roots *x509.CertPool)error{
 if hostname==""{return errors.New("TLS hostname required")}
 c,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 d:=tls.Dialer{Config:&tls.Config{ServerName:hostname,RootCAs:roots,MinVersion:tls.VersionTLS12}}
 conn,e:=d.DialContext(c,"tcp",address)
 if e!=nil{return errors.New("dedicated front TLS hostname or trust check failed; certificate may still be pending")}
 return conn.Close()
}

func waitNativeActivation(ctx context.Context,limit,interval time.Duration,verify func(context.Context)error)error{
 if limit<=0||interval<=0||verify==nil{return errors.New("invalid activation wait")}
 c,cancel:=context.WithTimeout(ctx,limit);defer cancel()
 for{
  if c.Err()!=nil{return errors.New("dedicated process/listener proof not available before activation deadline")}
  if e:=verify(c);e==nil&&c.Err()==nil{return nil}
  timer:=time.NewTimer(interval)
  select{
  case <-c.Done():timer.Stop();return errors.New("dedicated process/listener proof not available before activation deadline")
  case <-timer.C:
  }
 }
}
