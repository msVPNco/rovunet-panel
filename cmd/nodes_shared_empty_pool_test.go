package cmd

import (
 "errors"
 "os"
 "path/filepath"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)

func TestSharedQuotaEmptyPoolStateReceipt(t *testing.T){
 dir:=t.TempDir();server:=sharedquota.ID()
 fail:=errors.New("bootstrap failed")
 if e:=prepareEmptyPoolState(dir,server,func(create bool)error{if !create{t.Fatal("fresh state not admitted")};return fail});!errors.Is(e,fail){t.Fatal(e)}
 if _,e:=os.Lstat(filepath.Join(dir,"empty-pool.server"));!os.IsNotExist(e){t.Fatal("receipt published before success")}
 if e:=prepareEmptyPoolState(dir,server,func(create bool)error{if !create{t.Fatal("fresh state not admitted")};return nil});e!=nil{t.Fatal(e)}
 if e:=prepareEmptyPoolState(dir,server,func(create bool)error{if create{t.Fatal("recreation allowed after receipt")};return nil});e!=nil{t.Fatal(e)}
 if e:=prepareEmptyPoolState(dir,sharedquota.ID(),func(bool)error{t.Fatal("mismatched receipt accepted");return nil});e==nil{t.Fatal("wrong node accepted")}
 // A previously enrolled or partially initialized agent is never fresh.
 other:=t.TempDir()
 if e:=os.WriteFile(filepath.Join(other,"controller.pub"),[]byte("existing"),0600);e!=nil{t.Fatal(e)}
 if e:=prepareEmptyPoolState(other,server,func(create bool)error{if create{t.Fatal("recreation allowed with existing agent state")};return fail});!errors.Is(e,fail){t.Fatal(e)}
}
