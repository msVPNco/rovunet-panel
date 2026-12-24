package cmd

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "regexp"
 "strconv"
 "strings"
 "syscall"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/network"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
 "golang.org/x/sys/unix"
)

const coordinatorUnit = "rovunet-coordinator.service"
const coordinatorUnitPath = "/etc/systemd/system/"+coordinatorUnit
const coordinatorBinary = "/usr/local/bin/rovunet"
const coordinatorListen = "127.0.0.1:17895"

func coordinatorUnitBody()[]byte{return []byte(`[Unit]
Description=Rovunet shared subscription coordinator (private loopback)
Wants=network-online.target
After=network-online.target
[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/bin/rovunet nodes --dir /var/lib/rovunet-quota/federation-manager serve --listen 127.0.0.1:17895
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateDevices=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/rovunet-quota/federation-manager
[Install]
WantedBy=multi-user.target
`)}
type coordinatorServiceReceipt struct{Version int; Controller, Digest, Phase string}
func serviceDigest(body []byte)string{h:=sha256.Sum256(body);return hex.EncodeToString(h[:])}
func coordinatorReceipt(dir,unit,controller string,body []byte)(coordinatorServiceReceipt,bool,error){
 want:=coordinatorServiceReceipt{1,controller,serviceDigest(body),"planned"}
 path:=filepath.Join(dir,"coordinator-service.json")
 if _,e:=os.Lstat(path);os.IsNotExist(e){
  if _,e=os.Lstat(unit);!os.IsNotExist(e){return want,false,errors.New("existing coordinator unit without receipt; retained")}
  return want,false,nil
 }else if e!=nil{return want,false,e}
 raw,e:=privateRead(path,4096);if e!=nil{return want,false,e}
 var got coordinatorServiceReceipt
 if sharedquota.Strict(raw,&got)!=nil||got.Version!=1||got.Controller!=want.Controller||got.Digest!=want.Digest||(got.Phase!="planned"&&got.Phase!="installed"&&got.Phase!="started"){return want,false,errors.New("coordinator service receipt differs; retained")}
 return got,true,nil
}
func exactCoordinatorUnit(path string,body []byte)error{
 fd,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return e};defer fd.Close()
 st,e:=fd.Stat();if e!=nil{return e};own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0644||st.Size()!=int64(len(body)){return errors.New("coordinator service file differs; retained")}
 raw,e:=io.ReadAll(io.LimitReader(fd,int64(len(body))+1));if e!=nil{return e}
 if !bytes.Equal(raw,body){return errors.New("coordinator service content differs; retained")};return nil
}
func publishCoordinatorUnit(path string,body []byte,allowCreate bool)error{
 if _,e:=os.Lstat(path);e==nil{return exactCoordinatorUnit(path,body)}else if !os.IsNotExist(e){return e}
 if !allowCreate{return errors.New("committed coordinator unit missing; recover existing state")}
 parent:=filepath.Dir(path);canon,e:=filepath.EvalSymlinks(parent);if e!=nil||canon!=parent{return errors.New("unsafe unit directory")}
 st,e:=os.Lstat(parent);if e!=nil{return e};own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||!st.IsDir()||st.Mode().Perm()&0022!=0{return errors.New("unsafe unit directory")}
 tmp,e:=os.CreateTemp(parent,".rovunet-coordinator-");if e!=nil{return e}
 name:=tmp.Name();defer os.Remove(name);defer tmp.Close()
 if e=tmp.Chmod(0644);e!=nil{return e};if _,e=tmp.Write(body);e!=nil{return e};if e=tmp.Sync();e!=nil{return e};if e=tmp.Close();e!=nil{return e}
 if e=unix.Renameat2(unix.AT_FDCWD,name,unix.AT_FDCWD,path,unix.RENAME_NOREPLACE);e!=nil{return e}
 if e=safefile.SyncDir(parent);e!=nil{return e};return exactCoordinatorUnit(path,body)
}
func coordinatorUnitIdentity(raw,path string,allowMissing,requireMissing bool)error{
 m:=map[string]string{}
 for _,line:=range strings.Split(strings.TrimSpace(raw),"\n"){
  k,v,ok:=strings.Cut(line,"=");if !ok{return errors.New("unknown systemd identity")}
  if _,ok=m[k];ok{return errors.New("duplicate systemd property")};m[k]=v
 }
 for _,k:=range []string{"Id","LoadState","FragmentPath","DropInPaths","NeedDaemonReload"}{if _,ok:=m[k];!ok{return errors.New("missing systemd identity property")}}
 if m["Id"]!=coordinatorUnit||m["DropInPaths"]!=""{return errors.New("foreign or overridden coordinator unit")}
 if allowMissing&&m["LoadState"]=="not-found"&&m["FragmentPath"]==""{return nil}
 if requireMissing||m["LoadState"]!="loaded"||m["FragmentPath"]!=path||m["NeedDaemonReload"]!="no"{return errors.New("foreign, masked or stale coordinator unit")}
 return nil
}
func coordinatorCtl(ctx context.Context,args ...string)([]byte,error){
 c,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
 return exec.CommandContext(c,"systemctl",args...).Output()
}
func checkCoordinatorUnit(ctx context.Context,allowMissing,requireMissing bool)error{
 raw,e:=coordinatorCtl(ctx,"show",coordinatorUnit,"--property=Id,LoadState,FragmentPath,DropInPaths,NeedDaemonReload")
 if e!=nil&&(!allowMissing||!strings.Contains(string(raw),"LoadState=not-found")){return errors.New("systemd coordinator identity unavailable")}
 return coordinatorUnitIdentity(string(raw),coordinatorUnitPath,allowMissing,requireMissing)
}
func coordinatorPID(ctx context.Context)(string,error){
 raw,e:=coordinatorCtl(ctx,"show",coordinatorUnit,"--property=MainPID","--value")
 pid:=strings.TrimSpace(string(raw));v,parse:=strconv.ParseUint(pid,10,32)
 if e!=nil||parse!=nil||v<=1||strconv.FormatUint(v,10)!=pid{return "",errors.New("coordinator MainPID unavailable")};return pid,nil
}
var coordinatorSocketPID=regexp.MustCompile(`pid=([0-9]+)`)
func verifyCoordinatorSocket(raw,pid string)error{
 lines:=strings.Split(strings.TrimSpace(raw),"\n")
 if len(lines)!=1{return errors.New("unexpected coordinator listener count")}
 fields:=strings.Fields(lines[0]);if len(fields)<5||fields[0]!="LISTEN"||fields[3]!=coordinatorListen{return errors.New("coordinator is not bound exclusively to its loopback address")}
 pids:=coordinatorSocketPID.FindAllStringSubmatch(lines[0],-1)
 if len(pids)==0{return errors.New("coordinator listener identity unavailable")}
 for _,p:=range pids{if p[1]!=pid{return errors.New("foreign coordinator listener")}}
 return nil
}
func verifyCoordinatorRunning(ctx context.Context)error{
 if e:=checkCoordinatorUnit(ctx,false,false);e!=nil{return e}
 if _,e:=coordinatorCtl(ctx,"is-enabled","--quiet",coordinatorUnit);e!=nil{return errors.New("coordinator is not enabled")}
 if _,e:=coordinatorCtl(ctx,"is-active","--quiet",coordinatorUnit);e!=nil{return errors.New("coordinator is not active")}
 pid,e:=coordinatorPID(ctx);if e!=nil{return e}
 expected,e:=os.Stat(coordinatorBinary);if e!=nil{return e}
 actual,e:=os.Stat(filepath.Join("/proc",pid,"exe"));if e!=nil||!os.SameFile(expected,actual){return errors.New("coordinator MainPID does not use installed binary")}
 raw,e:=os.ReadFile(filepath.Join("/proc",pid,"cmdline"))
 want:=strings.Join([]string{coordinatorBinary,"nodes","--dir",managerRoot,"serve","--listen",coordinatorListen},"\x00")+"\x00"
 if e!=nil||string(raw)!=want{return errors.New("coordinator process arguments differ")}
 c,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 sockets,e:=exec.CommandContext(c,"ss","-H","-n","-l","-t","-p","sport = :17895").Output();if e!=nil{return errors.New("coordinator listener inspection failed")}
 if e=verifyCoordinatorSocket(string(sockets),pid);e!=nil{return e}
 again,e:=coordinatorPID(ctx);if e!=nil||again!=pid{return errors.New("coordinator MainPID changed")};return nil
}
func trustedCoordinatorExecutable()error{
 st,e:=os.Lstat(coordinatorBinary);if e!=nil{return e};own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=0||!st.Mode().IsRegular()||st.Mode().Perm()&0022!=0||st.Mode().Perm()&0111==0{return errors.New("trusted root-owned installed binary required")}
 actual,e:=os.Stat("/proc/self/exe");if e!=nil||!os.SameFile(st,actual){return errors.New("invoke the exact installed coordinator binary")}
 return nil
}
// The service starts the existing authority; it never creates or changes
// authority. Require the exact committed reader, including all HA guards,
// before publishing a unit or receipt. A planned/pending/frozen primary or
// unactivated/corrupt successor cannot pass this gate.
func coordinatorServiceController(dir string)(string,error){
 l,_,e:=loadManager(dir);if e!=nil||l==nil{return "",errors.New("committed operational coordinator required")}
 return l.Controller,nil
}
func installCoordinatorService(ctx context.Context,dir string)error{
 if dir!=managerRoot{return errors.New("persistent service requires canonical coordinator directory")}
 if e:=trustedCoordinatorExecutable();e!=nil{return e}
 // Never create a manager ledger or replace a partial installation.
 if _,e:=coordinatorServiceController(dir);e!=nil{return e}
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return e};defer unlock()
 controller,e:=coordinatorServiceController(dir);if e!=nil{return e}
 body:=coordinatorUnitBody();r,exists,e:=coordinatorReceipt(dir,coordinatorUnitPath,controller,body);if e!=nil{return e}
 path:=filepath.Join(dir,"coordinator-service.json")
 if r.Phase=="started"{
  if e=exactCoordinatorUnit(coordinatorUnitPath,body);e!=nil{return e}
  // A deliberately stopped/disabled or altered service is not auto-adopted.
  return verifyCoordinatorRunning(ctx)
 }
 // In a planned retry a freshly written unit may need daemon-reload. Only
 // the exact private receipt and exact file are accepted before that action.
 if !exists{
  if e=checkCoordinatorUnit(ctx,true,true);e!=nil{return e}
  if e=network.PortFree(17895,"tcp");e!=nil{return e}
  if e=atomicJSON(path,r);e!=nil{return e}
 }else if r.Phase=="planned"{
  if e=network.PortFree(17895,"tcp");e!=nil{return e}
  if e=checkCoordinatorUnit(ctx,true,false);e!=nil{
   // A previous file publication can leave systemd's cache stale. Refuse
   // unknown/drop-in/alternate fragments, permit reload only exact unit.
   if e=exactCoordinatorUnit(coordinatorUnitPath,body);e!=nil{return e}
   raw,err:=coordinatorCtl(ctx,"show",coordinatorUnit,"--property=Id,LoadState,FragmentPath,DropInPaths,NeedDaemonReload")
   if err!=nil||coordinatorUnitIdentity(strings.ReplaceAll(string(raw),"NeedDaemonReload=yes","NeedDaemonReload=no"),coordinatorUnitPath,false,false)!=nil{return errors.New("coordinator unit identity not confirmed")}
  }
 }else{
  if e=checkCoordinatorUnit(ctx,false,false);e!=nil{return e}
  if _,e=coordinatorCtl(ctx,"is-active","--quiet",coordinatorUnit);e==nil{
   if e=exactCoordinatorUnit(coordinatorUnitPath,body);e!=nil{return e}
   if e=verifyCoordinatorRunning(ctx);e!=nil{return e}
   r.Phase="started";return atomicJSON(path,r)
  }
  if e=network.PortFree(17895,"tcp");e!=nil{return e}
 }
 if e=publishCoordinatorUnit(coordinatorUnitPath,body,r.Phase=="planned");e!=nil{return e}
 if r.Phase=="planned"{
  if _,e=coordinatorCtl(ctx,"daemon-reload");e!=nil{return errors.New("coordinator daemon reload failed")}
  if e=checkCoordinatorUnit(ctx,false,false);e!=nil{return e}
  r.Phase="installed";if e=atomicJSON(path,r);e!=nil{return e}
 }
 if e=network.PortFree(17895,"tcp");e!=nil{return e}
 if _,e=coordinatorCtl(ctx,"enable",coordinatorUnit);e!=nil{return errors.New("coordinator enable failed")}
 if _,e=coordinatorCtl(ctx,"start",coordinatorUnit);e!=nil{return errors.New("coordinator start failed")}
 deadline,cancel:=context.WithTimeout(ctx,20*time.Second);defer cancel()
 for {
  if e=verifyCoordinatorRunning(deadline);e==nil{break}
  select{case <-deadline.Done():return errors.New("coordinator service did not prove loopback readiness");case <-time.After(250*time.Millisecond):}
 }
 r.Phase="started";return atomicJSON(path,r)
}
func newCoordinatorServiceCommand(dir *string)*cobra.Command{
 return &cobra.Command{Use:"install-service",Short:"Explicitly install/enable the private persistent coordinator service",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if e:=installCoordinatorService(c.Context(),*dir);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Coordinator systemd service verified on private loopback; no public TLS route configured.")
  return nil
 }}
}
