package menu

import (
 "bufio"
 "errors"
 "fmt"
 "io"
 "strconv"
 "strings"

 "github.com/msVPNco/rovunet-panel/internal/i18n"
)

// No credentials or raw coordinator state cross the menu boundary.
type VPSRow struct {
 ID, Host, Country, State string
 Retired bool
 ReservedGB, ClosingGB int64
}
type VPSState struct {
 Initialized bool
 Rows []VPSRow
 UnfundedAccounts int
 FrontTag, FrontState string
 Accounts []VPSAccountRow
}
type VPSAdd struct {
 IP, Fingerprint, Domain, Email, CandidateFile, SHA256 string
}
type VPSOperations struct {
 List func()(VPSState,error)
 Init func()error
 Add func(VPSAdd)error
 Remove func(string)error
 Sync func()error
 Check func()error
 InstallService func()error
 ActivateFront func(string,bool)error
 CreateAccount func(VPSAccountCreate)(string,error)
 AccountLinks func(string)([]string,error)
 RevokeAccount func(string)error
 RenewAccount func(string,int64,int)error
 LegacyAudit func()(VPSLegacyAudit,error)
 LegacyInventory func()([]VPSLegacyRow,*VPSLegacyPlan,error)
 LegacyPlan func(string,int64)(VPSLegacyPlan,error)
 LegacyMigrate func(VPSLegacyPlan)error
 LegacyCancel func(VPSLegacyPlan)error
 StandbyStatus func()VPSStandbyStatus
 StandbySetup func(string,string)error
}
var VPSManager VPSOperations // wired in cmd, like Dispatcher

func vpsText(w io.Writer,key i18n.Key){fmt.Fprintln(w,i18n.T(key))}
func vpsInput(r *bufio.Reader,w io.Writer,key i18n.Key)(string,error){
 fmt.Fprint(w,i18n.T(key)+": ")
 line,e:=r.ReadString('\n');if e!=nil{return "",e};return strings.TrimSpace(line),nil
}
func vpsYes(r *bufio.Reader,w io.Writer,key i18n.Key)(bool,error){
 v,e:=vpsInput(r,w,key);return strings.EqualFold(v,"yes")||v=="بله",e
}
func vpsHealth(state string)i18n.Key{
 switch state{
 case "ready":return i18n.VPSReady
 case "retired":return i18n.VPSRetired
 case "stale":return i18n.VPSStale
 case "unavailable":return i18n.VPSUnavailable
 default:return i18n.VPSUnverified
 }
}
func vpsRows(w io.Writer,state VPSState)[]VPSRow{
 var active []VPSRow
 for _,row:=range state.Rows{if !row.Retired{active=append(active,row)}}
 vpsText(w,i18n.VPSActive)
 for i,row:=range active{
  fmt.Fprintf(w,"%d) %s  [%s]  %s  %s  ",i+1,row.Host,row.ID,row.Country,i18n.T(vpsHealth(row.State)))
  fmt.Fprintf(w,i18n.T(i18n.VPSReserved)+"\n",row.ReservedGB,row.ClosingGB)
 }
 if len(active)==0{vpsText(w,i18n.VPSNone)}
 vpsText(w,i18n.VPSRetiredList)
 for _,row:=range state.Rows{if row.Retired{
  fmt.Fprintf(w,"%s  [%s]  %s  ",row.Host,row.ID,row.Country)
  fmt.Fprintf(w,i18n.T(i18n.VPSReserved)+"\n",row.ReservedGB,row.ClosingGB)
 }}
 if state.UnfundedAccounts>0{fmt.Fprintf(w,i18n.T(i18n.VPSUnfunded)+"\n",state.UnfundedAccounts)}
 return active
}
func vpsAddInput(r *bufio.Reader,w io.Writer)(VPSAdd,bool,error){
 var a VPSAdd
 for _,row:=range []struct{key i18n.Key;value *string;required bool}{
  {i18n.VPSIP,&a.IP,true},{i18n.VPSFingerprint,&a.Fingerprint,true},
  {i18n.VPSDomain,&a.Domain,true},{i18n.VPSEmail,&a.Email,true},
  {i18n.VPSCandidate,&a.CandidateFile,false},{i18n.VPSDigest,&a.SHA256,true},
 }{
  v,e:=vpsInput(r,w,row.key);if e!=nil{return a,false,e};if v=="0"||row.required&&v==""{return a,false,nil};*row.value=v
 }
 yes,e:=vpsYes(r,w,i18n.VPSAddConfirm);return a,yes,e
}
func runVPSMenu(r *bufio.Reader,w io.Writer,ops VPSOperations)error{
 if ops.List==nil||ops.Init==nil||ops.Add==nil||ops.Remove==nil||ops.Sync==nil||ops.Check==nil{return errors.New("VPS management unavailable")}
 for {
  vpsText(w,i18n.MenuVPSManage)
  state,e:=ops.List()
  if e!=nil{vpsText(w,i18n.VPSStateError)}else if !state.Initialized{vpsText(w,i18n.VPSNotInitialized)}
  var active []VPSRow
  initAllowed:=e==nil&&!state.Initialized
  if initAllowed&&ops.StandbyStatus!=nil{initAllowed=ops.StandbyStatus().Role=="none"}
  if e==nil&&state.Initialized{
   active=vpsRows(w,state)
   fmt.Fprintln(w,"1) "+i18n.T(i18n.VPSAddNode))
   fmt.Fprintln(w,"2) "+i18n.T(i18n.VPSRemoveNode))
   fmt.Fprintln(w,"3) "+i18n.T(i18n.VPSSync))
   fmt.Fprintln(w,"5) "+i18n.T(i18n.MenuVPSPreview))
   if ops.InstallService!=nil{fmt.Fprintln(w,"6) "+i18n.T(i18n.VPSInstallService))}
   if ops.ActivateFront!=nil&&state.FrontTag!=""{
    fmt.Fprintf(w,"%s: %s (%s)\n",i18n.T(i18n.VPSFrontStatus),state.FrontTag,i18n.T(vpsFrontState(state.FrontState)))
    if state.FrontState=="disabled"||state.FrontState=="pending"{fmt.Fprintln(w,"7) "+i18n.T(vpsFrontAction(state.FrontState)))}
   }
   if ops.CreateAccount!=nil&&ops.AccountLinks!=nil&&ops.RevokeAccount!=nil&&ops.RenewAccount!=nil{fmt.Fprintln(w,"8) "+i18n.T(i18n.VPSAccounts))}
   if ops.LegacyAudit!=nil{fmt.Fprintln(w,"9) "+i18n.T(i18n.VPSLegacyAudit))}
   if state.FrontState=="enabled"&&ops.LegacyInventory!=nil&&ops.LegacyPlan!=nil&&ops.LegacyMigrate!=nil&&ops.LegacyCancel!=nil{fmt.Fprintln(w,"10) "+i18n.T(i18n.VPSLegacyMigrate))}
  }else{
   if initAllowed{fmt.Fprintln(w,"4) "+i18n.T(i18n.VPSInit))}
   fmt.Fprintln(w,"5) "+i18n.T(i18n.MenuVPSPreview))
  }
  if ops.StandbyStatus!=nil{fmt.Fprintln(w,"11) "+i18n.T(i18n.VPSStandbyMenu))}
  fmt.Fprintln(w,"0) "+i18n.T(i18n.MenuBack))
  choice,readErr:=vpsInput(r,w,i18n.MenuChoice);if readErr!=nil{return readErr}
  if choice=="0"||choice=="back"{return nil}
  if choice=="5"{if ops.Check()!=nil{vpsText(w,i18n.VPSActionFailed)};continue}
  if choice=="11"&&ops.StandbyStatus!=nil{if e=runVPSStandbyMenu(r,w,ops);e!=nil{return e};continue}
  if e!=nil{continue}
  if !state.Initialized{
   if choice=="4"&&initAllowed{yes,e:=vpsYes(r,w,i18n.VPSInitConfirm);if e!=nil{return e};if yes{if ops.Init()!=nil{vpsText(w,i18n.VPSActionFailed)}else{vpsText(w,i18n.VPSInitialized)}}}
   continue
  }
  switch choice{
  case "1":
   a,yes,e:=vpsAddInput(r,w);if e!=nil{return e};if !yes{continue}
   if ops.Add(a)!=nil{vpsText(w,i18n.VPSActionFailed);continue}
   vpsText(w,i18n.VPSEnrolled)
   if ops.Sync()!=nil{vpsText(w,i18n.VPSSyncIncomplete)}
  case "2":
   if len(active)==0{continue}
   sel,e:=vpsInput(r,w,i18n.VPSRemoveSelect);if e!=nil{return e}
   n,e:=strconv.Atoi(sel);if e!=nil||n<1||n>len(active){continue}
   row:=active[n-1]
   fmt.Fprintf(w,"%s [%s]\n",row.Host,row.ID)
   yes,e:=vpsYes(r,w,i18n.VPSRemoveConfirm);if e!=nil{return e};if !yes{continue}
   if ops.Remove(row.ID)!=nil{vpsText(w,i18n.VPSActionFailed)}else{vpsText(w,i18n.VPSRemoved)}
  case "7":
   if ops.ActivateFront==nil||state.FrontTag==""||(state.FrontState!="disabled"&&state.FrontState!="pending"){continue}
   yes,e:=vpsYes(r,w,i18n.VPSFrontConfirm);if e!=nil{return e};if !yes{continue}
   if ops.ActivateFront(state.FrontTag,state.FrontState=="pending")!=nil{vpsText(w,i18n.VPSActionFailed)}else{vpsText(w,i18n.VPSFrontDone)}
  case "8":
   if ops.CreateAccount!=nil&&ops.AccountLinks!=nil&&ops.RevokeAccount!=nil&&ops.RenewAccount!=nil{if e=runVPSAccounts(r,w,ops);e!=nil{return e}}
  case "9":
   if ops.LegacyAudit!=nil{audit,e:=ops.LegacyAudit();if e!=nil{vpsText(w,i18n.VPSActionFailed)}else{fmt.Fprintf(w,i18n.T(i18n.VPSLegacySummary)+"\n",audit.Active,audit.Archived,audit.BoundFinite,audit.UnboundFinite,audit.UnlimitedOrSpecial,audit.IdentityConflict);vpsText(w,i18n.VPSLegacyNoChange)}}
  case "10":
   if state.FrontState=="enabled"&&ops.LegacyInventory!=nil&&ops.LegacyPlan!=nil&&ops.LegacyMigrate!=nil&&ops.LegacyCancel!=nil{if e=runVPSLegacyMigration(r,w,ops);e!=nil{return e}}
  case "6":
   if ops.InstallService==nil{continue}
   yes,e:=vpsYes(r,w,i18n.VPSServiceConfirm);if e!=nil{return e};if !yes{continue}
   if ops.InstallService()!=nil{vpsText(w,i18n.VPSActionFailed)}else{vpsText(w,i18n.VPSServiceInstalled)}
  case "3":
   if ops.Sync()!=nil{vpsText(w,i18n.VPSSyncIncomplete)}else{vpsText(w,i18n.VPSSynced)}
  }
 }
}
