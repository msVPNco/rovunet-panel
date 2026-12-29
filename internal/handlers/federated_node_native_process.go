package handlers

import (
 "bytes"
 "context"
 "errors"
 "net"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/service"
)

// Verify the *running* native unit, not just a stored unit file or active
// status. A service started before its first SQL grant must not be reported
// ready if it still uses delayed counters / cannot admit bound accounts.
func verifyNativeMainProcess(ctx context.Context,unit string,cfg *config.Config,t *config.TunnelConfig,b config.SQLiteBinding)error{
 pidForUnit:=func()(string,error){
  raw,e:=exec.CommandContext(ctx,"systemctl","show","--property=MainPID","--value",unit).Output()
  if e!=nil{return "",e}
  p:=strings.TrimSpace(string(raw));pid,e:=strconv.ParseUint(p,10,32)
  if e!=nil||pid<=1||strconv.FormatUint(pid,10)!=p{return "",errors.New("native service has no main process")}
  return p,nil
 }
 pid,e:=pidForUnit();if e!=nil{return errors.New("native service process unavailable")}
 proc:=filepath.Join("/proc",pid)
 self,e:=config.SelfPath();if e!=nil{return e}
 installed,e:=os.Stat(self);if e!=nil{return e}
 running,e:=os.Stat(filepath.Join(proc,"exe"))
 if e!=nil||!os.SameFile(installed,running){return errors.New("native service is not running the current candidate binary")}
 raw,e:=os.ReadFile(filepath.Join(proc,"cmdline"))
 if e!=nil||len(raw)>32768{return errors.New("native service arguments unavailable")}
 if e=verifyNativeProcessArgs(raw,cfg,t,b);e!=nil{return e}
 after,e:=pidForUnit();if e!=nil||after!=pid{return errors.New("native service process changed during readiness check")}
 return nil
}

func verifyNativeProcessArgs(raw []byte,cfg *config.Config,t *config.TunnelConfig,b config.SQLiteBinding)error{
 if t==nil||t.VLESS==nil||len(raw)==0||raw[len(raw)-1]!=0{return errors.New("native command line unavailable")}
 args:=bytes.Split(raw[:len(raw)-1],[]byte{0})
 if len(args)<3||string(args[1])!="vless"||string(args[2])!="serve"{return errors.New("unexpected native main process")}
 v:=t.VLESS
 expected:=map[string]string{
  "--listen":net.JoinHostPort("127.0.0.1",strconv.Itoa(v.Port)),
  "--path":v.Path,"--secret-file":v.SecretFile,"--users-file":cfg.Path(),
  "--block-ports":v.ResolvedBlockPorts(),"--preview-quota-directory":b.Directory,"--preview-quota-id":b.Store,
 }
 if len(args)!=3+2*len(expected){return errors.New("native service not running exact strict quota arguments")}
 for i:=3;i<len(args);i+=2{
  name:=string(args[i]);want,ok:=expected[name]
  if !ok||want!=string(args[i+1]){return errors.New("native service strict quota argument mismatch")}
  delete(expected,name)
 }
 if len(expected)!=0{return errors.New("missing strict native quota argument")}
 return nil
}


// CheckLegacyNativeProcesses proves every enabled native listener accepting
// a legacy finite account uses the installed binary and exact SQL binding.
// Other transports with independent finite authority were already excluded.
func CheckLegacyNativeProcesses(ctx context.Context,cfg *config.Config,u config.UserConfig)error{
 if e:=CheckLegacyNativeExport(cfg,u);e!=nil{return e}
 n:=0
 for i:=range cfg.Tunnels{
  t:=&cfg.Tunnels[i]
  if !t.Enabled||t.Transport!=config.TransportVLESS{continue}
  f:=cfg.VLESSFront(t)
  if f==nil||!f.Enabled||f.Tag!=cfg.SharedSubscriptionFront{return errors.New("legacy native listener not attached to verified TLS front")}
  if e:=verifyNativeMainProcess(ctx,service.TunnelServiceName(t.Tag)+".service",cfg,t,*u.SQLiteMeter);e!=nil{return e}
  n++
 }
 if n==0{return errors.New("no active local native listener")}
 return nil
}
