//go:build linux

package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "os"
 "path/filepath"
 "testing"
 "time"

 "filippo.io/age"
)

func TestStandbyDailyArchiveBoundedAndNeverAuthority(t *testing.T){
 pub,key,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 standby,ack,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 identity,e:=age.GenerateX25519Identity();if e!=nil{t.Fatal(e)}
 dir:=filepath.Join(t.TempDir(),"store");if e=os.Mkdir(dir,0700);e!=nil{t.Fatal(e)}
 l:=&Ledger{Version:1,Controller:BindingID(pub)}
 id,e:=l.Create("fixture",10,time.Now().Add(time.Hour));if e!=nil{t.Fatal(e)}
 if e=InitStandbyStore(dir,pub,identity,standby);e!=nil{t.Fatal(e)}
 w,d,e:=SealStandbyCheckpoint(l,key,identity.Recipient(),1,"");if e!=nil{t.Fatal(e)}
 if _,e=AcceptStandbyCheckpoint(dir,w,pub,identity,ack,1,"");e!=nil{t.Fatal(e)}
 // Actual integrated daily archive after commit.
 name:=standbyDailyName(time.Now().Unix()/86400)
 archive,e:=os.ReadFile(filepath.Join(dir,name));if e!=nil{t.Fatal(e)}
 var env standbyDailyArchive;var body standbyDailyBody;var rec standbyRecord
 if !standbyCanonical(archive,&env)||!ed25519.Verify(standby,env.Body,env.Signature)||!standbyCanonical(env.Body,&body)||
  !standbyCanonical(body.Record,&rec)||rec.Digest!=d||bytes.Contains(archive,[]byte(l.Account(id).Token)){t.Fatal("invalid encrypted daily archive")}
 info,e:=os.Stat(filepath.Join(dir,name));if e!=nil||info.Mode().Perm()!=0600{t.Fatal("archive mode",e)}
 if _,e=AcceptStandbyCheckpoint(dir,w,pub,identity,ack,1,"");e!=nil{t.Fatal(e)}
 again,e:=os.ReadFile(filepath.Join(dir,name));if e!=nil||!bytes.Equal(archive,again){t.Fatal("same-day checkpoint replaced",e)}
 // Simulate progression of UTC days under the actual locked filesystem.
 f,e:=lockStandbyStore(dir);if e!=nil{t.Fatal(e)}
 base:=time.Now().UTC().Truncate(24*time.Hour).Add(24*time.Hour)
 for i:=0;i<14;i++{if e=writeStandbyDaily(f,&rec,ack,base.Add(time.Duration(i)*24*time.Hour));e!=nil{f.Close();t.Fatal(e)}}
 if e=writeStandbyDaily(f,&rec,ack,base);e==nil{f.Close();t.Fatal("clock rollback overwrote newer daily slot")}
 if e=f.Close();e!=nil{t.Fatal(e)}
 names,e:=filepath.Glob(filepath.Join(dir,"daily-*.json"));if e!=nil||len(names)!=7{t.Fatal("daily archive exceeded seven slots",e)}
 // Archives must NOT replace a missing authority highwater.
 if e=os.Remove(filepath.Join(dir,standbyStateName));e!=nil{t.Fatal(e)}
 if _,_,e=ReadStandbyStore(dir,pub,identity,standby);e==nil{t.Fatal("archive used as live authority")}
 if e=InitStandbyStore(dir,pub,identity,standby);e==nil{t.Fatal("archive reset highwater")}
}
