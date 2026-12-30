package handlers

import (
	"fmt"
	"os"

	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
)

type handlerFunc func(ctx *actions.Context) error

var dispatchers = map[string]handlerFunc{}

func register(id string, fn handlerFunc) {
	dispatchers[id] = fn
}

// Dispatch routes an action to its handler.
func Dispatch(id string, ctx *actions.Context) error {
	fn, ok := dispatchers[id]
	if !ok {
		return fmt.Errorf("no handler registered for action %q", id)
	}
	return dispatchWithSharedFrontMaintenance(id,ctx,fn)
}

func dispatchWithSharedFrontMaintenance(id string,ctx *actions.Context,fn handlerFunc)error{
	if cfg,ok:=ctx.Config.(*config.Config);ok&&cfg!=nil&&sharedFrontMaintenanceAction(id){
		release,err:=config.LockSharedFrontMaintenance(cfg.Path(),false)
		if err!=nil{return err};defer release()
		// An interactive menu may have been open before an activation.
		if err=cfg.RefreshIfChanged();err!=nil {
			if !os.IsNotExist(err)||(id!=actions.SystemInstall&&id!=actions.QuickWizard&&id!=actions.SystemRestore){return err}
		}
		if cfg.HasSharedLegacyAuthority() && sharedLegacyDestructiveAction(id){return config.ErrSharedLegacyAuthority}
	}
	return fn(ctx)
}

// Only actions known to be read-only bypass the maintenance lease. Backup,
// share, diagnostics and doctor may publish, collect or repair state.
func sharedFrontMaintenanceAction(id string)bool{
	switch id{
	case actions.TunnelStatus,actions.TunnelLogs,actions.RouterStatus,actions.ConfigExport:
		return false
	default:return true
	}
}

func init() {
	register(actions.TunnelAdd, handleTunnelAdd)
	register(actions.TunnelRemove, handleTunnelRemove)
	register(actions.TunnelStart, handleTunnelStart)
	register(actions.TunnelStop, handleTunnelStop)
	register(actions.TunnelShare, handleTunnelShare)
	register(actions.TunnelStatus, handleTunnelStatus)
	register(actions.TunnelLogs, handleTunnelLogs)
	register(actions.TunnelEdit, handleTunnelEdit)
	register(actions.RouterStatus, handleRouterStatus)
	register(actions.RouterMode, handleRouterMode)
	register(actions.RouterSwitch, handleRouterSwitch)
	register(actions.QuickWizard, handleQuickWizard)
	register(actions.SystemInstall, handleSystemInstall)
	register(actions.SystemUninstall, handleSystemUninstall)
	register(actions.SystemUpdate, handleSystemUpdate)
	register(actions.SystemRestart, handleSystemRestart)
	register(actions.SystemUsers, handleSystemUsers)
	register(actions.SystemTelegram, handleSystemTelegram)
	register(actions.SystemStats, handleSystemStats)
	register(actions.SystemDiag, handleSystemDiag)
	register(actions.SystemDoctor, handleSystemDoctor)
	register(actions.SystemCertificates, handleSystemCertificates)
	register(actions.SystemMTU, handleSystemMTU)
	register(actions.SystemBackup, handleSystemBackup)
	register(actions.SystemRestore, handleSystemRestore)
	register(actions.WarpToggle, handleWarp)
	register(actions.ConfigExport, handleConfigExport)
	register(actions.ConfigImport, handleConfigImport)
	register(actions.ConfigAddress, handleConfigAddress)
}

// Conservative until a coordinated lifecycle command exists. Read-only
// diagnostics that genuinely do not mutate remain handled by the old gate.
func sharedLegacyDestructiveAction(id string)bool{
 switch id{
 case actions.TunnelAdd,actions.TunnelRemove,actions.TunnelStart,actions.TunnelStop,actions.TunnelEdit,actions.RouterMode,actions.RouterSwitch,actions.QuickWizard,actions.SystemInstall,actions.SystemUninstall,actions.SystemUpdate,actions.SystemRestart,actions.SystemUsers,actions.SystemDoctor,actions.SystemCertificates,actions.SystemMTU,actions.SystemRestore,actions.WarpToggle,actions.ConfigImport,actions.ConfigAddress:
  return true
 }
 return false
}
