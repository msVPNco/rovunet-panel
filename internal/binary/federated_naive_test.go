package binary

import (
 "errors"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/safefile"
)
func TestSharedQuotaDedicatedRuntimeJournal(t *testing.T){
 dir:=t.TempDir();dest:=filepath.Join(dir,"caddy-naive");receipt:=filepath.Join(dir,"receipt.json")
 exe,e:=os.Executable();if e!=nil{t.Fatal(e)}
 st,e:=os.Stat(exe);if e!=nil{t.Fatal(e)}
 hash,e:=FileSHA256(exe);if e!=nil{t.Fatal(e)}
 a:=pinnedTransport{Name:"fixture",Size:st.Size(),SHA256:hash}
 server:="0123456789abcdef0123456789abcdef"
 stages:=0
 stage:=func(dir string)(string,error){
  stages++
  tmp,e:=os.CreateTemp(dir,".rovunet-transport-");if e!=nil{return "",e};name:=tmp.Name();tmp.Close()
  return name,safefile.Copy(exe,name,0755)
 }
 if e=os.WriteFile(dest,[]byte("foreign engine"),0755);e!=nil{t.Fatal(e)}
 if installDedicatedPinned(dest,receipt,server,a,stage,func(string)error{return nil})==nil||stages!=0{t.Fatal("unowned runtime adopted or overwritten")}
 raw,e:=os.ReadFile(dest);if e!=nil||string(raw)!="foreign engine"{t.Fatal("foreign runtime changed")}
 if e=os.Remove(dest);e!=nil{t.Fatal(e)}
 fault:=errors.New("simulated ownership write failure")
 if e=installDedicatedPinned(dest,receipt,server,a,stage,func(string)error{return fault});!errors.Is(e,fault){t.Fatal(e)}
 installed,e:=os.Stat(dest);if e!=nil{t.Fatal(e)}
 if e=installDedicatedPinned(dest,receipt,server,a,stage,func(string)error{return nil});e!=nil{t.Fatal(e)}
 again,e:=os.Stat(dest);if e!=nil||!os.SameFile(installed,again)||stages!=1{t.Fatal("retry replaced runtime")}
 if e=installDedicatedPinned(dest,receipt,server,a,stage,func(string)error{t.Fatal("committed runtime re-recorded");return nil});e!=nil{t.Fatal(e)}
 if e=os.Remove(dest);e!=nil{t.Fatal(e)}
 if installDedicatedPinned(dest,receipt,server,a,stage,func(string)error{return nil})==nil||stages!=1{t.Fatal("missing committed runtime recreated")}
}
func TestSharedQuotaDedicatedRuntimePinnedFixture(t *testing.T){
 dir:=os.Getenv("ROVUNET_DEDICATED_NAIVE_FIXTURE")
 if dir==""{t.Skip("real reviewed engine fixture only")}
 if e:=os.MkdirAll(dir,0700);e!=nil{t.Fatal(e)}
 a,_,e:=transportAsset("caddy-naive",runtime.GOOS,runtime.GOARCH);if e!=nil{t.Fatal(e)}
 dest:=filepath.Join(dir,"caddy-naive");receipt:=filepath.Join(dir,"receipt.json")
 if e=installDedicatedPinned(dest,receipt,"0123456789abcdef0123456789abcdef",a,func(dir string)(string,error){return stageTransport("caddy-naive",dir)},func(string)error{return nil});e!=nil{t.Fatal(e)}
 if e=VerifyDedicatedNaiveRuntimeFile(dest);e!=nil{t.Fatal(e)}
 if out,e:=exec.Command(dest,"version").CombinedOutput();e!=nil{t.Fatal("reviewed engine failed to execute",e,string(out))}
 if e=installDedicatedPinned(dest,receipt,"0123456789abcdef0123456789abcdef",a,func(string)(string,error){t.Fatal("verified runtime redownloaded");return "",nil},func(string)error{return nil});e!=nil{t.Fatal(e)}
 t.Log("verified and executed reviewed runtime for",runtime.GOARCH,a.SHA256)
}
