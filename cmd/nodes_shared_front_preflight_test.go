package cmd

import (
 "strings"
 "testing"
)
func TestSharedFrontRuntimeIdentity(t *testing.T){
 unit:="rovunet-naive.service";path:="/etc/systemd/system/"+unit
 raw:="Id="+unit+"\nFragmentPath="+path+"\nLoadState=loaded\nActiveState=active\nNeedDaemonReload=no\nDropInPaths=\nMainPID=123\n"
 if p,e:=sharedFrontUnitProperties(raw,unit,path);e!=nil||p!="123"{t.Fatal(p,e)}
 for _,bad:=range []string{
  strings.Replace(raw,"LoadState=loaded","LoadState=masked",1),
  strings.Replace(raw,"ActiveState=active","ActiveState=inactive",1),
  strings.Replace(raw,"DropInPaths=\n","DropInPaths=/tmp/override\n",1),
  strings.Replace(raw,"NeedDaemonReload=no","NeedDaemonReload=yes",1),
  strings.Replace(raw,path,"/tmp/foreign.service",1),
  strings.Replace(raw,"MainPID=123","MainPID=0",1),
  raw+"Id="+unit+"\n",
 }{if _,e:=sharedFrontUnitProperties(bad,unit,path);e==nil{t.Fatal("unsafe unit accepted")}}
 good:=`LISTEN 0 128 *:443 *:* users:(("caddy",pid=123,fd=5))`
 if e:=sharedFrontSockets(good,"123");e!=nil{t.Fatal(e)}
 for _,bad:=range []string{"",strings.Replace(good,":443",":80",1),strings.Replace(good,"pid=123","pid=321",1),good+"\n"+strings.Replace(good,"pid=123","pid=321",1)}{if e:=sharedFrontSockets(bad,"123");e==nil{t.Fatal("foreign listener accepted")}}
}
