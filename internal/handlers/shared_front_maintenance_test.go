package handlers

import (
 "errors"
 "path/filepath"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/actions"
 "github.com/msVPNco/rovunet-panel/internal/config"
)
func TestSharedQuotaMaintenanceActionGate(t *testing.T){
 cfg:=config.Default()
 if e:=cfg.SaveTo(filepath.Join(t.TempDir(),"config.json"));e!=nil{t.Fatal(e)}
 ctx:=&actions.Context{Config:cfg}
 held,e:=config.LockSharedFrontMaintenance(cfg.Path(),true);if e!=nil{t.Fatal(e)};defer held()
 called:=0
 stub:=func(*actions.Context)error{called++;return nil}
 for _,id:=range []string{actions.TunnelStart,actions.TunnelStop,actions.TunnelRemove,actions.TunnelEdit,actions.SystemRestart,actions.SystemUninstall,actions.SystemUpdate,actions.SystemRestore,actions.WarpToggle,actions.SystemUsers,actions.ConfigImport}{
  if e=dispatchWithSharedFrontMaintenance(id,ctx,stub);!errors.Is(e,config.ErrSharedFrontBusy){t.Fatal(id,"not fenced",e)}
 }
 if called!=0{t.Fatal("mutating handler invoked")}
 for _,id:=range []string{actions.TunnelStatus,actions.TunnelLogs,actions.RouterStatus}{
  if e=dispatchWithSharedFrontMaintenance(id,ctx,stub);e!=nil{t.Fatal("read-only handler blocked",id,e)}
 }
 if called!=3{t.Fatal("read-only handlers not invoked")}
}
