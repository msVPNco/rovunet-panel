package menu

import (
 "bufio"
 "fmt"
 "io"

 "github.com/msVPNco/rovunet-panel/internal/i18n"
)

// Only allow-listed roles and metadata cross the menu boundary.
type VPSReplicaRow struct {
 Role,State,CommitTime string
 Sequence uint64
}
type VPSStandbyStatus struct {
 Role,CommitTime string
 Sequence uint64
 SetupAllowed bool
 Replicas []VPSReplicaRow
}

func standbyRole(role string)i18n.Key{
 switch role{
 case "none":return i18n.VPSStandbyNone
 case "standalone":return i18n.VPSStandbyStandalone
 case "primary":return i18n.VPSStandbyPrimary
 case "frozen":return i18n.VPSStandbyFrozen
 case "sealed":return i18n.VPSStandbySealed
 case "primary-pending":return i18n.VPSStandbyPending
 case "candidate":return i18n.VPSStandbyCandidate
 case "successor":return i18n.VPSStandbySuccessor
 case "receiver-only","receiver":return i18n.VPSStandbyReceiver
 case "genesis-receiver":return i18n.VPSStandbyGenesis
 default:return i18n.VPSStandbyUnknown
 }
}
func standbyPosition(w io.Writer,sequence uint64,at string){
 if sequence==0{return}
 fmt.Fprintf(w,i18n.T(i18n.VPSStandbySequence)+"\n",sequence)
 if at!=""{fmt.Fprintf(w,i18n.T(i18n.VPSStandbyTime)+"\n",at)}
}
func runVPSStandbyMenu(r *bufio.Reader,w io.Writer,ops VPSOperations)error{
 for{
  v:=ops.StandbyStatus()
  vpsText(w,i18n.VPSStandbyMenu)
  vpsText(w,standbyRole(v.Role))
  standbyPosition(w,v.Sequence,v.CommitTime)
  for _,row:=range v.Replicas{
   var key i18n.Key=i18n.VPSStandbyUnknown
   switch row.State{case "verified":key=i18n.VPSStandbyVerified;case "awaiting":key=i18n.VPSStandbyAwaiting}
   fmt.Fprintf(w,"%s: %s\n",i18n.T(standbyRole(row.Role)),i18n.T(key))
   standbyPosition(w,row.Sequence,row.CommitTime)
  }
  vpsText(w,i18n.VPSStandbyLimit)
  allowed:=ops.StandbySetup!=nil&&v.SetupAllowed&&(v.Role=="standalone"||v.Role=="primary-pending")
  fmt.Fprintln(w,"1) "+i18n.T(i18n.VPSStandbyRefresh))
  if allowed{fmt.Fprintln(w,"2) "+i18n.T(i18n.VPSStandbySetup))}
  fmt.Fprintln(w,"0) "+i18n.T(i18n.MenuBack))
  choice,e:=vpsInput(r,w,i18n.MenuChoice);if e!=nil{return e}
  if choice=="0"||choice=="back"{return nil}
  if choice!="2"||!allowed{continue}
  vpsText(w,i18n.VPSStandbySetupHelp)
  profile,e:=vpsInput(r,w,i18n.VPSStandbyProfile);if e!=nil{return e};if profile==""||profile=="0"{continue}
  key,e:=vpsInput(r,w,i18n.VPSStandbyKeyPath);if e!=nil{return e};if key==""||key=="0"{continue}
  yes,e:=vpsYes(r,w,i18n.VPSStandbySetupConfirm);if e!=nil{return e};if !yes{continue}
  if ops.StandbySetup(profile,key)!=nil{vpsText(w,i18n.VPSActionFailed)}else{vpsText(w,i18n.VPSStandbySetupDone)}
 }
}
