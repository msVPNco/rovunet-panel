package cmd

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
)
func TestSharedQuotaCoordinatorUnitPublication(t *testing.T){
 dir:=t.TempDir();unit:=filepath.Join(dir,coordinatorUnit);body:=coordinatorUnitBody();controller:=strings.Repeat("a",32)
 for _,line:=range []string{"ExecStart="+coordinatorBinary+" nodes --dir "+managerRoot+" serve --listen "+coordinatorListen,"ProtectSystem=strict","ReadWritePaths="+managerRoot,"NoNewPrivileges=yes"}{if !strings.Contains(string(body),line){t.Fatal("missing service constraint",line)}}
 if e:=os.WriteFile(unit,[]byte("foreign"),0644);e!=nil{t.Fatal(e)}
 if _,_,e:=coordinatorReceipt(dir,unit,controller,body);e==nil{t.Fatal("foreign unit adopted")}
 if e:=publishCoordinatorUnit(unit,body,true);e==nil{t.Fatal("foreign unit overwritten")}
 raw,e:=os.ReadFile(unit);if e!=nil||string(raw)!="foreign"{t.Fatal("foreign unit changed")}
 if e=os.Remove(unit);e!=nil{t.Fatal(e)}
 r,exists,e:=coordinatorReceipt(dir,unit,controller,body);if e!=nil||exists||r.Phase!="planned"{t.Fatal("wrong fresh receipt",e)}
 if e=atomicJSON(filepath.Join(dir,"coordinator-service.json"),r);e!=nil{t.Fatal(e)}
 if e=publishCoordinatorUnit(unit,body,true);e!=nil{t.Fatal(e)}
 before,e:=os.Stat(unit);if e!=nil{t.Fatal(e)}
 if e=publishCoordinatorUnit(unit,body,true);e!=nil{t.Fatal(e)}
 after,e:=os.Stat(unit);if e!=nil||!os.SameFile(before,after){t.Fatal("exact retry replaced unit")}
 if _,_,e=coordinatorReceipt(dir,unit,strings.Repeat("b",32),body);e==nil{t.Fatal("changed coordinator identity accepted")}
 if e=os.Remove(unit);e!=nil{t.Fatal(e)}
 if e=publishCoordinatorUnit(unit,body,false);e==nil{t.Fatal("missing committed unit recreated")}
 if e=os.Symlink(filepath.Join(dir,"coordinator-service.json"),unit);e!=nil{t.Fatal(e)}
 if e=publishCoordinatorUnit(unit,body,true);e==nil{t.Fatal("symlink accepted")}
}
func TestSharedQuotaCoordinatorUnitIdentity(t *testing.T){
 missing:="Id="+coordinatorUnit+"\nLoadState=not-found\nFragmentPath=\nDropInPaths=\nNeedDaemonReload=no\n"
 good:="Id="+coordinatorUnit+"\nLoadState=loaded\nFragmentPath="+coordinatorUnitPath+"\nDropInPaths=\nNeedDaemonReload=no\n"
 if e:=coordinatorUnitIdentity(missing,coordinatorUnitPath,true,true);e!=nil{t.Fatal(e)}
 if e:=coordinatorUnitIdentity(good,coordinatorUnitPath,false,false);e!=nil{t.Fatal(e)}
 for _,raw:=range []string{missing,strings.Replace(good,"DropInPaths=","DropInPaths=/foreign.conf",1),strings.Replace(good,"NeedDaemonReload=no","NeedDaemonReload=yes",1),strings.Replace(good,"LoadState=loaded","LoadState=masked",1),strings.Replace(good,coordinatorUnitPath,"/elsewhere",1)}{if e:=coordinatorUnitIdentity(raw,coordinatorUnitPath,false,false);e==nil{t.Fatal("invalid unit identity accepted")}}
 valid:="LISTEN 0 4096 127.0.0.1:17895 0.0.0.0:* users:((\"rovunet\",pid=123,fd=3))"
 if e:=verifyCoordinatorSocket(valid,"123");e!=nil{t.Fatal(e)}
 for _,raw:=range []string{"",strings.Replace(valid,"127.0.0.1","0.0.0.0",1),strings.Replace(valid,"pid=123","pid=456",1),valid+"\n"+valid,strings.Replace(valid,"pid=123","pid=123,pid=456",1)}{if e:=verifyCoordinatorSocket(raw,"123");e==nil{t.Fatal("foreign listener accepted")}}
}
