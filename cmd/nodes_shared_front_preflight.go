package cmd

import (
 "bytes"
 "context"
 "crypto/tls"
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "syscall"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/service"
 "github.com/msVPNco/rovunet-panel/internal/transport"
 "github.com/spf13/cobra"
)

func readSharedFrontFile(path string,mode os.FileMode,limit int64)([]byte,error){
 canon,e:=filepath.EvalSymlinks(path)
 if e!=nil||canon!=path{return nil,errors.New("front file path is not canonical")}
 for parent:=filepath.Dir(path);;parent=filepath.Dir(parent){
  st,e:=os.Lstat(parent);if e!=nil{return nil,errors.New("front directory unavailable")}
  own,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||own.Uid!=0||!st.IsDir()||st.Mode().Perm()&0022!=0{return nil,errors.New("unsafe front directory")}
  if parent=="/"{break}
 }
 f,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return nil,errors.New("front file unavailable")};defer f.Close()
 st,e:=f.Stat();if e!=nil{return nil,errors.New("front file unavailable")}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=0||own.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=mode||st.Size()<=0||st.Size()>limit{return nil,errors.New("unsafe or unexpected front file")}
 raw,e:=io.ReadAll(io.LimitReader(f,limit+1));if e!=nil||int64(len(raw))!=st.Size(){return nil,errors.New("front file changed during read")}
 return raw,nil
}
func sharedFrontUnitProperties(raw,unit,path string)(string,error){
 values:=map[string]string{}
 for _,line:=range strings.Split(strings.TrimSpace(raw),"\n"){
  k,v,ok:=strings.Cut(line,"=");if !ok{return "",errors.New("invalid front unit properties")}
  if _,ok=values[k];ok{return "",errors.New("duplicate front unit property")};values[k]=v
 }
 if len(values)!=7||values["Id"]!=unit||values["FragmentPath"]!=path||values["LoadState"]!="loaded"||values["ActiveState"]!="active"||values["NeedDaemonReload"]!="no"{
  return "",errors.New("foreign, stopped or stale front unit")
 }
 if d,ok:=values["DropInPaths"];!ok||d!=""{return "",errors.New("front overrides are not supported")}
 pid:=values["MainPID"]
 if pid==""||pid=="0"||pid=="1"||strings.Trim(pid,"0123456789")!=""||strings.HasPrefix(pid,"0"){return "",errors.New("front MainPID unavailable")}
 return pid,nil
}
func sharedFrontSockets(raw,pid string)error{
 for _,line:=range strings.Split(strings.TrimSpace(raw),"\n"){
  f:=strings.Fields(line)
  if len(f)<5||f[0]!="LISTEN"||!strings.HasSuffix(f[3],":443"){return errors.New("front TLS listener unavailable")}
  pids:=coordinatorSocketPID.FindAllStringSubmatch(line,-1)
  if len(pids)==0{return errors.New("front TLS listener owner unavailable")}
  for _,p:=range pids{if p[1]!=pid{return errors.New("foreign TLS listener")}}
 }
 return nil
}
func checkInstalledSharedFront(ctx context.Context,tag,domain,path string)error{
 unit:=service.TunnelServiceName(tag)+".service"
 unitPath:=filepath.Join("/etc/systemd/system",unit)
 bin:=filepath.Join(config.DefaultBinDir,"caddy-naive")
 expectedUnit:=service.RenderUnit(&service.Unit{Name:service.TunnelServiceName(tag),Description:"Rovunet Panel NaiveProxy: "+tag,ExecStartPre:"+"+coordinatorBinary+" subscriptions-before-serve",ExecStart:fmt.Sprintf("%s run --config %s --adapter caddyfile",bin,path),User:"root",Group:"root",After:"network.target",Restart:"always",WorkingDir:filepath.Dir(path)})
 raw,e:=readSharedFrontFile(unitPath,0644,64<<10)
 if e!=nil||string(raw)!=expectedUnit{return errors.New("installed front unit differs from ordinary managed unit; retained")}
 pidForUnit:=func()(string,error){
  raw,e:=coordinatorCtl(ctx,"show",unit,"--property=Id,FragmentPath,LoadState,ActiveState,NeedDaemonReload,DropInPaths,MainPID");if e!=nil{return "",errors.New("front unit unavailable")}
  return sharedFrontUnitProperties(string(raw),unit,unitPath)
 }
 pid,e:=pidForUnit();if e!=nil{return e}
 st,e:=os.Lstat(bin);if e!=nil{return errors.New("front executable missing")}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=0||!st.Mode().IsRegular()||st.Mode().Perm()&0022!=0||st.Mode().Perm()&0111==0{return errors.New("unsafe front executable")}
 actual,e:=os.Stat(filepath.Join("/proc",pid,"exe"));if e!=nil||!os.SameFile(st,actual){return errors.New("front executable differs")}
 args,e:=os.ReadFile(filepath.Join("/proc",pid,"cmdline"))
 if e!=nil||string(args)!=strings.Join([]string{bin,"run","--config",path,"--adapter","caddyfile",""},"\x00"){return errors.New("front arguments differ")}
 c,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 sockets,e:=exec.CommandContext(c,"ss","-H","-n","-l","-t","-p","sport = :443").Output()
 if e!=nil{return errors.New("front listener inspection failed")}
 if e=sharedFrontSockets(string(sockets),pid);e!=nil{return e}
 dialer:=tls.Dialer{Config:&tls.Config{ServerName:domain,MinVersion:tls.VersionTLS12}}
 conn,e:=dialer.DialContext(c,"tcp","127.0.0.1:443")
 if e!=nil{return errors.New("installed front TLS hostname or system trust verification failed")}
 if e=conn.Close();e!=nil{return errors.New("front TLS verification failed")}
 after,e:=pidForUnit();if e!=nil||after!=pid{return errors.New("front MainPID changed")}
 return nil
}
func preflightSharedSubscription(ctx context.Context,dir,tag string)error{
 if dir!=managerRoot||config.ValidateTagName(tag)!=nil{return errors.New("canonical coordinator and valid front tag required")}
 if e:=trustedCoordinatorExecutable();e!=nil{return e}
 if _,_,e:=loadManager(dir);e!=nil{return errors.New("initialize coordinator first")}
 if e:=exactCoordinatorUnit(coordinatorUnitPath,coordinatorUnitBody());e!=nil{return errors.New("coordinator service identity not confirmed")}
 if e:=verifyCoordinatorRunning(ctx);e!=nil{return e}
 if _,e:=readSharedFrontFile(config.DefaultConfigFile,0600,16<<20);e!=nil{return e}
 cfg,e:=config.Load();if e!=nil{return errors.New("installed configuration unavailable")}
 path:=filepath.Join(config.TunnelDir(tag),"Caddyfile")
 old,e:=readSharedFrontFile(path,0600,16<<20);if e!=nil{return e}
 next,e:=transport.PlanSharedSubscriptionActivation(cfg,tag,old);if e!=nil{return e}
 if e=checkInstalledSharedFront(ctx,tag,cfg.GetTunnel(tag).Domain,path);e!=nil{return e}
 // Caddy validate uses a private temporary file, never the active path.
 // No service operation or persisted config change is done in preflight.
 f,e:=os.CreateTemp(filepath.Dir(path),".shared-front-preflight-");if e!=nil{return errors.New("cannot stage private candidate")}
 defer os.Remove(f.Name());defer f.Close()
 if _,e=f.Write(next);e!=nil{return errors.New("cannot stage private candidate")}
 if e=f.Close();e!=nil{return errors.New("cannot close private candidate")}
 c,cancel:=context.WithTimeout(ctx,30*time.Second);defer cancel()
 if e=exec.CommandContext(c,filepath.Join(config.DefaultBinDir,"caddy-naive"),"validate","--config",f.Name(),"--adapter","caddyfile").Run();e!=nil{return errors.New("front candidate validation failed; active files retained")}
 return cfg.WithCurrentFile(func()error{
  current,e:=readSharedFrontFile(path,0600,16<<20)
  if e!=nil||!bytes.Equal(current,old){return errors.New("front changed during preflight")}
  return nil
 })
}
func newSharedSubscriptionPreflightCommand(dir *string)*cobra.Command{
 var tag string
 c:=&cobra.Command{Use:"preflight-subscription",Short:"Validate the existing TLS front and exact shared subscription candidate without activating it",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if e:=preflightSharedSubscription(c.Context(),*dir,tag);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Existing front identity, TLS and candidate validated; nothing activated or restarted.")
  return nil
 }}
 c.Flags().StringVar(&tag,"front","","Existing first legacy TLS front tag");_ = c.MarkFlagRequired("front")
 return c
}
