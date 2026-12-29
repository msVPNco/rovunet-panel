package menu

import (
 "bufio"
 "bytes"
 "errors"
 "strings"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/i18n"
)
func TestVPSManagementMenu(t *testing.T){
 previous:=i18n.Current();defer i18n.Set(previous);i18n.Set(i18n.EN)
 active:=VPSRow{ID:strings.Repeat("a",32),Host:"192.0.2.1",Country:"DE",State:"ready",ReservedGB:8}
 retired:=VPSRow{ID:strings.Repeat("b",32),Host:"192.0.2.2",Country:"US",State:"retired",Retired:true,ClosingGB:3}
 state:=VPSState{Initialized:true,Rows:[]VPSRow{active,retired},UnfundedAccounts:1}
 var removed []string;var added []VPSAdd;syncs:=0;inits:=0
 ops:=VPSOperations{List:func()(VPSState,error){return state,nil},Init:func()error{inits++;return nil},Add:func(a VPSAdd)error{added=append(added,a);return nil},Remove:func(id string)error{removed=append(removed,id);return nil},Sync:func()error{syncs++;return errors.New("private error")},Check:func()error{return nil}}
 var w bytes.Buffer
 // Retired nodes are not selectable; cancellation must not call remove.
 input:="2\n2\n2\n1\nno\n2\n1\nyes\n1\n0\n1\n192.0.2.3\nSHA256:fixture\nvps.example.test\nowner@example.test\n/candidate\n"+strings.Repeat("a",64)+"\nyes\n0\n"
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader(input)),&w,ops);e!=nil{t.Fatal(e)}
 if inits!=0||len(removed)!=1||removed[0]!=active.ID||len(added)!=1||added[0].IP!="192.0.2.3"||added[0].Fingerprint!="SHA256:fixture"||added[0].CandidateFile!="/candidate"||syncs!=1{t.Fatal("menu dispatched incorrect operation")}
 for _,want:=range []string{"Removed nodes","closing: 3 GiB","no free quota: 1","Sync incomplete","VPS removed from the feed"}{if !strings.Contains(w.String(),want){t.Fatalf("missing menu information %q",want)}}
 if strings.Contains(w.String(),"private error"){t.Fatal("backend diagnostic leaked")}
}
func TestVPSManagementInitializationAndLanguage(t *testing.T){
 previous:=i18n.Current();defer i18n.Set(previous);i18n.Set(i18n.FA)
 var w bytes.Buffer;inits:=0;calls:=0
 ops:=VPSOperations{List:func()(VPSState,error){return VPSState{},nil},Init:func()error{inits++;return nil},Add:func(VPSAdd)error{calls++;return nil},Remove:func(string)error{calls++;return nil},Sync:func()error{calls++;return nil},Check:func()error{return nil}}
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader("1\n2\n3\n4\nno\n4\nبله\n0\n")),&w,ops);e!=nil{t.Fatal(e)}
 if calls!=0||inits!=1||!strings.Contains(w.String(),"راه‌اندازی پنل مادر"){t.Fatal("initialization gate or translation failed")}
 ops.List=func()(VPSState,error){return VPSState{},errors.New("state invalid")}
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader("4\n1\n2\n0\n")),&w,ops);e!=nil{t.Fatal(e)}
 if calls!=0||inits!=1{t.Fatal("corrupt state allowed mutation")}
}

func TestVPSPersistentServiceConfirmation(t *testing.T){
 previous:=i18n.Current();defer i18n.Set(previous);i18n.Set(i18n.EN)
 var w bytes.Buffer;calls:=0
 ops:=VPSOperations{List:func()(VPSState,error){return VPSState{Initialized:true},nil},Init:func()error{return nil},Add:func(VPSAdd)error{return nil},Remove:func(string)error{return nil},Sync:func()error{return nil},Check:func()error{return nil},InstallService:func()error{calls++;return nil}}
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader("6\nno\n6\nyes\n0\n")),&w,ops);e!=nil{t.Fatal(e)}
 if calls!=1||!strings.Contains(w.String(),"public TLS route still required"){t.Fatal("persistent service confirmation or limitation missing")}
}

func TestVPSSharedAccountAndFrontMenu(t *testing.T){
 previous:=i18n.Current();defer i18n.Set(previous);i18n.Set(i18n.EN)
 id:=strings.Repeat("a",32)
 state:=VPSState{Initialized:true,FrontTag:"naive",FrontState:"disabled",Accounts:[]VPSAccountRow{{ID:id,Name:"fixture",AllNodes:true,QuotaGB:4}}}
 activated,recovered,created,links,revoked,renewed,audits,syncs:=0,0,0,0,0,0,0,0
 ops:=VPSOperations{
  List:func()(VPSState,error){return state,nil},Init:func()error{return nil},Add:func(VPSAdd)error{return nil},Remove:func(string)error{return nil},Sync:func()error{syncs++;return nil},Check:func()error{return nil},
  ActivateFront:func(tag string,recover bool)error{if tag!="naive"{t.Fatal("wrong front")};if recover{recovered++}else{activated++};state.FrontState="enabled";return nil},
  CreateAccount:func(a VPSAccountCreate)(string,error){created++;if a.Name!="new"||a.GB!=4||a.Days!=30{t.Fatal("wrong creation")};return id,nil},
  AccountLinks:func(got string)([]string,error){links++;if got!=id{t.Fatal("wrong link selection")};return []string{"https://fixture.invalid/sub/explicit-only.json"},nil},
  RevokeAccount:func(got string)error{revoked++;if got!=id{t.Fatal("wrong revoke selection")};return nil},
  RenewAccount:func(got string,gb int64,days int)error{renewed++;if got!=id||gb!=8||days!=31{t.Fatal("wrong renewal")};return nil},
  LegacyAudit:func()(VPSLegacyAudit,error){audits++;return VPSLegacyAudit{Active:2,Archived:1,BoundFinite:1,UnboundFinite:1},nil},
 }
 var w bytes.Buffer
 input:="7\nno\n7\nyes\n8\n1\nnew\n4\n30\nno\n1\nnew\n4\n30\nyes\n2\n2\n2\n1\n3\n1\nno\n3\n1\nyes\n4\n1\n8\n31\nyes\n0\n9\n0\n"
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader(input)),&w,ops);e!=nil{t.Fatal(e)}
 if activated!=1||created!=1||links!=1||revoked!=1||renewed!=1||audits!=1||syncs!=3||strings.Count(w.String(),"https://fixture.invalid/sub/explicit-only.json")!=1{t.Fatal("incorrect grouped menu dispatch")}
 state.FrontState="pending"
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader("7\nno\n7\nyes\n0\n")),&w,ops);e!=nil||recovered!=1{t.Fatal("recovery confirmation failed",e)}
}

func TestVPSLegacyMigrationMenu(t *testing.T){
 previous:=i18n.Current();defer i18n.Set(previous);i18n.Set(i18n.EN)
 id:=strings.Repeat("a",32);op:=strings.Repeat("b",32)
 plan:=VPSLegacyPlan{ID:id,Operation:op,TotalGB:5,LocalGB:2,RemoteGB:3,Confirmed:500,Expires:"2027-01-01T00:00:00Z"}
 var pending *VPSLegacyPlan
 plans,migrations,cancels,syncs:=0,0,0,0
 ops:=VPSOperations{
  List:func()(VPSState,error){return VPSState{Initialized:true,FrontState:"enabled",FrontTag:"naive"},nil},Init:func()error{return nil},Add:func(VPSAdd)error{return nil},Remove:func(string)error{return nil},Sync:func()error{syncs++;return nil},Check:func()error{return nil},
  LegacyInventory:func()([]VPSLegacyRow,*VPSLegacyPlan,error){return []VPSLegacyRow{{ID:id,Name:"fixture",TotalGB:5}},pending,nil},
  LegacyPlan:func(got string,gb int64)(VPSLegacyPlan,error){plans++;if got!=id||gb!=2{t.Fatal("wrong account or split")};return plan,nil},
  LegacyMigrate:func(got VPSLegacyPlan)error{migrations++;if got!=plan{t.Fatal("wrong operation")};return nil},
  LegacyCancel:func(got VPSLegacyPlan)error{cancels++;if got!=plan{t.Fatal("wrong pending operation")};return nil},
 }
 var w bytes.Buffer
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader("10\n2\n10\n1\n5\n10\n1\n2\nno\n10\n1\n2\nyes\n0\n")),&w,ops);e!=nil{t.Fatal(e)}
 if plans!=2||migrations!=1||cancels!=0||syncs!=1{t.Fatal("migration confirmation or invalid selection differed")}
 pending=&plan
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader("10\n2\nno\n10\n1\nyes\n10\n2\nyes\n0\n")),&w,ops);e!=nil{t.Fatal(e)}
 if plans!=2||migrations!=2||cancels!=1||syncs!=2{t.Fatal("pending operation was not recovered exactly")}
}

func TestVPSMigratedAccountLifecycleMenu(t *testing.T){
 previous:=i18n.Current();defer i18n.Set(previous);i18n.Set(i18n.EN)
 id:=strings.Repeat("a",32)
 row:=VPSAccountRow{ID:id,Name:"legacy",QuotaGB:5,ReservedGB:2,LocalGB:2,LegacyState:"unavailable",UsedBytes:600}
 links,stops,renews:=0,0,0
 ops:=VPSOperations{
  List:func()(VPSState,error){return VPSState{Initialized:true,Accounts:[]VPSAccountRow{row}},nil},
  AccountLinks:func(string)([]string,error){links++;return []string{"https://fixture.invalid/sub/existing.json"},nil},
  RevokeAccount:func(string)error{stops++;return nil},RenewAccount:func(string,int64,int)error{renews++;return nil},
 }
 var w bytes.Buffer
 if e:=runVPSAccounts(bufio.NewReader(strings.NewReader("2\n1\n3\n1\n4\n1\n0\n")),&w,ops);e!=nil{t.Fatal(e)}
 if links!=0||stops!=0||renews!=0||!strings.Contains(w.String(),"last confirmed only"){t.Fatal("unverified account action or usage warning differs")}
 row.LegacyState="verified"
 if e:=runVPSAccounts(bufio.NewReader(strings.NewReader("2\n1\n3\n1\n4\n1\n0\n")),&w,ops);e!=nil{t.Fatal(e)}
 if links!=1||stops!=0||renews!=0{t.Fatal("verified link or independent lifecycle guard differs")}
}
