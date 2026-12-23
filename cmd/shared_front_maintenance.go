package cmd

import (
 "strings"
 "sync"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/spf13/cobra"
)

// These mutating CLI paths bypass handlers.Dispatch. Guard the whole RunE,
// rather than just the final config write: several update services or quota
// state before saving config. Shared leases permit upgrade's child post-update.
// Do not guard the Caddy pre-start hook, service daemons or read-only probes.
func directSharedFrontMaintenance(path string)bool{
 switch path{
 case "restore","upgrade-installed","post-update","expire-users","complete-setup","core-sync-users","finite-accounting-migrate","carry-period","quota-preview-reconcile","subscriptions-refresh","geo-country",
 "subscription-v2 enable","subscription-v2 disable","subscription-v2 refresh","subscription-v2 initialize","subscription-v2 recover-commit","subscription-v2 repair-authority","subscription-v2 adopt-legacy",
 "recovery-checkpoint seal","recovery-checkpoint release","recovery-checkpoint activate-empty",
 "unlimited-accounting apply","unlimited-accounting observe":
  return true
 }
 return false
}
func wrapDirectSharedFrontMaintenance(run func(*cobra.Command,[]string)error,lock func()(func(),error))func(*cobra.Command,[]string)error{
 return func(c *cobra.Command,a []string)error{
  release,e:=lock();if e!=nil{return e};defer release()
  return run(c,a)
 }
}
var guardSharedFrontDirectOnce sync.Once
func guardSharedFrontDirectCommands(root *cobra.Command){
 guardSharedFrontDirectOnce.Do(func(){
  guardSharedFrontDirectTree(root,func()(func(),error){return config.LockSharedFrontMaintenance(config.DefaultConfigFile,false)})
 })
}
func guardSharedFrontDirectTree(root *cobra.Command,lock func()(func(),error)){
 var visit func(*cobra.Command)
 visit=func(c *cobra.Command){
  // Strip the root command name, not any positional arguments.
  path:=strings.TrimPrefix(c.CommandPath(),root.Name()+" ")
  if c.RunE!=nil&&directSharedFrontMaintenance(path){c.RunE=wrapDirectSharedFrontMaintenance(c.RunE,lock)}
  for _,child:=range c.Commands(){visit(child)}
 }
 visit(root)
}
