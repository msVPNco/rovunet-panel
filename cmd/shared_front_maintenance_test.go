package cmd

import (
 "errors"
 "testing"

 "github.com/spf13/cobra"
)
func TestSharedQuotaDirectMaintenanceGate(t *testing.T){
 root:=&cobra.Command{Use:"rovunet"}
 v2:=&cobra.Command{Use:"subscription-v2"}
 root.AddCommand(v2)
 calls:=0
 run:=func(*cobra.Command,[]string)error{calls++;return nil}
 update:=&cobra.Command{Use:"post-update",RunE:run}
 timer:=&cobra.Command{Use:"expire-users",RunE:run}
 hook:=&cobra.Command{Use:"subscriptions-before-serve",RunE:run}
 serve:=&cobra.Command{Use:"serve",RunE:run}
 enable:=&cobra.Command{Use:"enable",RunE:run}
 root.AddCommand(update,timer,hook);v2.AddCommand(serve,enable)
 busy:=errors.New("fixture maintenance busy")
 held:=true;locks,releases:=0,0
 guardSharedFrontDirectTree(root,func()(func(),error){
  locks++
  if held{return nil,busy}
  return func(){releases++},nil
 })
 for _,c:=range []*cobra.Command{update,timer,enable}{if e:=c.RunE(c,nil);!errors.Is(e,busy){t.Fatal(c.Name(),"not fenced",e)}}
 if calls!=0||locks!=3{t.Fatal("direct mutation bypassed lease")}
 for _,c:=range []*cobra.Command{hook,serve}{if e:=c.RunE(c,nil);e!=nil{t.Fatal(e)}}
 if calls!=2||locks!=3{t.Fatal("service startup unexpectedly fenced")}
 held=false
 if e:=update.RunE(update,nil);e!=nil||calls!=3||releases!=1{t.Fatal("direct lease not released",e)}
}
