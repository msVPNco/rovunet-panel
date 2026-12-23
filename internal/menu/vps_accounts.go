package menu

import (
 "bufio"
 "fmt"
 "io"
 "strconv"
 "strings"
 "unicode"

 "github.com/msVPNco/rovunet-panel/internal/i18n"
)
type VPSAccountRow struct{
 ID,Name,Expires,LegacyState string
 QuotaGB,ReservedGB,UsedBytes,PendingBytes,LocalGB int64
 Revoked,Expired,AllNodes bool
}
type VPSAccountCreate struct{Name string; GB int64; Days int}
type VPSLegacyAudit struct{Active,Archived,BoundFinite,UnboundFinite,UnlimitedOrSpecial,IdentityConflict int}
func vpsFrontState(s string)i18n.Key{
 switch s{case "enabled":return i18n.VPSFrontEnabled;case "pending":return i18n.VPSFrontPending;case "disabled":return i18n.VPSFrontDisabled;default:return i18n.VPSUnavailable}
}
func vpsFrontAction(s string)i18n.Key{if s=="pending"{return i18n.VPSFrontRecover};return i18n.VPSFrontActivate}
func vpsAccountName(s string)string{return strings.Map(func(r rune)rune{if unicode.IsControl(r){return ' '};return r},s)}
func vpsAccountBudget(r *bufio.Reader,w io.Writer)(int64,int,bool,error){
 raw,e:=vpsInput(r,w,i18n.VPSAccountQuota);if e!=nil{return 0,0,false,e}
 gb,e:=strconv.ParseInt(raw,10,64);if e!=nil||gb<1{return 0,0,false,nil}
 raw,e=vpsInput(r,w,i18n.VPSAccountDays);if e!=nil{return 0,0,false,e}
 days,e:=strconv.Atoi(raw);if e!=nil||days<1||days>3650{return 0,0,false,nil}
 return gb,days,true,nil
}
func runVPSAccounts(r *bufio.Reader,w io.Writer,ops VPSOperations)error{
 for{
  vpsText(w,i18n.VPSAccounts)
  state,e:=ops.List()
  if e!=nil||!state.Initialized{vpsText(w,i18n.VPSStateError);return nil}
  for i,a:=range state.Accounts{
   status:=i18n.Key(i18n.VPSAccountActive);if a.Revoked||a.Expired{status=i18n.VPSAccountStopped}
   policy:=i18n.Key(i18n.VPSAccountManual);if a.AllNodes{policy=i18n.VPSAccountAllNodes}
   fmt.Fprintf(w,"%d) %s [%s] %s %s\n",i+1,vpsAccountName(a.Name),a.ID,i18n.T(status),i18n.T(policy))
   fmt.Fprintf(w,i18n.T(i18n.VPSAccountStats)+"\n",a.QuotaGB,a.ReservedGB,float64(a.UsedBytes)/(1<<30),a.Expires)
   if a.LegacyState!=""{k:=i18n.Key(i18n.VPSLegacyObservationOK);if a.LegacyState=="staged"{k=i18n.VPSLegacyPending}else if a.LegacyState!="verified"{k=i18n.VPSLegacyObservationBad};vpsText(w,k);fmt.Fprintf(w,i18n.T(i18n.VPSLegacyReserveStats)+"\n",a.LocalGB,a.PendingBytes);vpsText(w,i18n.VPSLegacyLifecycleBlocked)}
  }
  fmt.Fprintln(w,"1) "+i18n.T(i18n.VPSAccountNew))
  fmt.Fprintln(w,"2) "+i18n.T(i18n.VPSAccountLink))
  fmt.Fprintln(w,"3) "+i18n.T(i18n.VPSAccountStop))
  fmt.Fprintln(w,"4) "+i18n.T(i18n.VPSAccountRenew))
  fmt.Fprintln(w,"0) "+i18n.T(i18n.MenuBack))
  choice,e:=vpsInput(r,w,i18n.MenuChoice);if e!=nil{return e}
  if choice=="0"||choice=="back"{return nil}
  if choice=="1"{
   name,e:=vpsInput(r,w,i18n.VPSAccountName);if e!=nil{return e};if name==""||name=="0"||strings.IndexFunc(name,unicode.IsControl)>=0{continue}
   gb,days,ok,e:=vpsAccountBudget(r,w);if e!=nil{return e};if !ok{continue}
   yes,e:=vpsYes(r,w,i18n.VPSAccountCreateConfirm);if e!=nil{return e};if !yes{continue}
   id,e:=ops.CreateAccount(VPSAccountCreate{name,gb,days});if e!=nil{vpsText(w,i18n.VPSActionFailed);continue}
   fmt.Fprintln(w,i18n.T(i18n.VPSAccountCreated),id)
   if ops.Sync()!=nil{vpsText(w,i18n.VPSSyncIncomplete)}
   continue
  }
  if choice!="2"&&choice!="3"&&choice!="4"{continue}
  sel,e:=vpsInput(r,w,i18n.VPSAccountSelect);if e!=nil{return e}
  n,e:=strconv.Atoi(sel);if e!=nil||n<1||n>len(state.Accounts){continue}
  a:=state.Accounts[n-1]
  if a.LegacyState!=""&&(choice=="3"||choice=="4"){vpsText(w,i18n.VPSLegacyLifecycleBlocked);continue}
  if choice=="2"&&a.LegacyState!=""&&a.LegacyState!="verified"{vpsText(w,i18n.VPSAccountLinkUnavailable);continue}
  switch choice{
  case "2":
   links,e:=ops.AccountLinks(a.ID);if e!=nil{vpsText(w,i18n.VPSAccountLinkUnavailable);continue}
   for _,link:=range links{fmt.Fprintln(w,link)}
  case "3":
   yes,e:=vpsYes(r,w,i18n.VPSAccountStopConfirm);if e!=nil{return e};if !yes{continue}
   if ops.RevokeAccount(a.ID)!=nil{vpsText(w,i18n.VPSActionFailed);continue}
   vpsText(w,i18n.VPSAccountChanged);if ops.Sync()!=nil{vpsText(w,i18n.VPSSyncIncomplete)}
  case "4":
   gb,days,ok,e:=vpsAccountBudget(r,w);if e!=nil{return e};if !ok{continue}
   yes,e:=vpsYes(r,w,i18n.VPSAccountRenewConfirm);if e!=nil{return e};if !yes{continue}
   if ops.RenewAccount(a.ID,gb,days)!=nil{vpsText(w,i18n.VPSAccountRenewBlocked);continue}
   vpsText(w,i18n.VPSAccountChanged);if ops.Sync()!=nil{vpsText(w,i18n.VPSSyncIncomplete)}
  }
 }
}

type VPSLegacyRow struct{ ID,Name string; TotalGB int64 }
type VPSLegacyPlan struct{ ID,Operation,Expires string; TotalGB,LocalGB,RemoteGB,Confirmed int64 }
func runVPSLegacyMigration(r *bufio.Reader,w io.Writer,ops VPSOperations)error{
 rows,pending,e:=ops.LegacyInventory()
 if e!=nil{vpsText(w,i18n.VPSActionFailed);return nil}
 var p VPSLegacyPlan
 cancel:=false
 if pending!=nil{
  p=*pending
  fmt.Fprintf(w,"%s [%s]\n",i18n.T(i18n.VPSLegacyPending),p.ID)
  choice,e:=vpsInput(r,w,i18n.VPSLegacyRecoveryChoice);if e!=nil{return e}
  if choice!="1"&&choice!="2"{return nil};cancel=choice=="2"
 }else{
  if len(rows)==0{vpsText(w,i18n.VPSNone);return nil}
  for i,a:=range rows{fmt.Fprintf(w,"%d) %s [%s] %d GiB\n",i+1,vpsAccountName(a.Name),a.ID,a.TotalGB)}
  raw,e:=vpsInput(r,w,i18n.VPSAccountSelect);if e!=nil{return e}
  n,e:=strconv.Atoi(raw);if e!=nil||n<1||n>len(rows){return nil}
  raw,e=vpsInput(r,w,i18n.VPSLegacyLocalQuota);if e!=nil{return e}
  gb,e:=strconv.ParseInt(raw,10,64);if e!=nil||gb<1||gb>=rows[n-1].TotalGB{return nil}
  p,e=ops.LegacyPlan(rows[n-1].ID,gb);if e!=nil{vpsText(w,i18n.VPSActionFailed);return nil}
 }
 fmt.Fprintf(w,i18n.T(i18n.VPSLegacyPlanSummary)+"\n",p.TotalGB,p.LocalGB,p.RemoteGB,p.Confirmed,p.Expires)
 key:=i18n.Key(i18n.VPSLegacyMigrateConfirm);if cancel{key=i18n.VPSLegacyCancelConfirm}
 yes,e:=vpsYes(r,w,key);if e!=nil||!yes{return e}
 if cancel{e=ops.LegacyCancel(p)}else{e=ops.LegacyMigrate(p)}
 if e!=nil{vpsText(w,i18n.VPSLegacyOpFailed);return nil}
 vpsText(w,i18n.VPSAccountChanged)
 if !cancel&&ops.Sync()!=nil{vpsText(w,i18n.VPSSyncIncomplete)}
 return nil
}
