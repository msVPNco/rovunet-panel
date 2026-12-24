package menu

import (
 "bufio"
 "bytes"
 "errors"
 "strings"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/i18n"
)

func TestVPSStandbyMenuSafeDispatch(t *testing.T){
 previous:=i18n.Current();defer i18n.Set(previous);i18n.Set(i18n.EN)
 var w bytes.Buffer
 status:=VPSStandbyStatus{Role:"standalone",SetupAllowed:true}
 calls,inits:=0,0
 ops:=VPSOperations{
  List:func()(VPSState,error){return VPSState{Initialized:status.Role=="standalone"||status.Role=="primary"},nil},
  Init:func()error{inits++;return nil},Add:func(VPSAdd)error{return nil},Remove:func(string)error{return nil},Sync:func()error{return nil},Check:func()error{return nil},
  StandbyStatus:func()VPSStandbyStatus{return status},
  StandbySetup:func(profile,key string)error{
   calls++;if profile!="/fixture/profile"||key!="/fixture/key"{t.Fatal("wrong local file names")}
   if calls==1{return errors.New("private diagnostic")}
   status=VPSStandbyStatus{Role:"primary",Sequence:9,CommitTime:"2026-01-01T00:00:00Z"};return nil
  },
 }
 input:="11\n2\n0\n2\n/fixture/profile\n/fixture/key\nno\n2\n/fixture/profile\n/fixture/key\nyes\n2\n/fixture/profile\n/fixture/key\nyes\n2\n0\n0\n"
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader(input)),&w,ops);e!=nil{t.Fatal(e)}
 if calls!=2||inits!=0{t.Fatal("unexpected setup dispatch")}
 for _,want:=range []string{"Verified local ACK sequence: 9","No automatic promotion on outage","Initial durable standby ACK verified"}{if !strings.Contains(w.String(),want){t.Fatalf("missing %q",want)}}
 if strings.Contains(w.String(),"private diagnostic"){t.Fatal("backend diagnostic leaked")}
 // Local replica only: ordinary initialization must not be a promotion,
 // and a stale or staged candidate must never dispatch primary setup.
 for _,role:=range []string{"receiver-only","candidate","unavailable","frozen","sealed","successor"}{
  status=VPSStandbyStatus{Role:role,SetupAllowed:true,Replicas:[]VPSReplicaRow{{Role:"receiver",State:"verified",Sequence:7}}}
  w.Reset()
  if e:=runVPSMenu(bufio.NewReader(strings.NewReader("4\n11\n2\n1\n0\n0\n")),&w,ops);e!=nil{t.Fatal(e)}
  if calls!=2||inits!=0||!strings.Contains(w.String(),"Verified local ACK sequence: 7"){t.Fatal("unsafe role or missing replica position",role)}
 }
 i18n.Set(i18n.FA);w.Reset();status=VPSStandbyStatus{Role:"receiver-only"}
 if e:=runVPSMenu(bufio.NewReader(strings.NewReader("11\n0\n0\n")),&w,ops);e!=nil||!strings.Contains(w.String(),"گیرنده پشتیبان")||!strings.Contains(w.String(),"مادرشدن خودکار"){t.Fatal("Persian status/limitation missing",e)}
}
