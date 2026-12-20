package cmd

import (
 "os"
 "path/filepath"
 "testing"
)

func TestFederationPrivateFiles(t *testing.T){
 dir:=t.TempDir();p:=filepath.Join(dir,"snapshot")
 if e:=privateCreate(p,[]byte("fixture"));e!=nil{t.Fatal(e)}
 if e:=privateCreate(p,[]byte("replacement"));e==nil{t.Fatal("overwriting allowed")}
 if raw,e:=privateRead(p,32);e!=nil||string(raw)!="fixture"{t.Fatal("private roundtrip failed")}
 if _,e:=privateRead(p,1);e==nil{t.Fatal("unbounded read")}
 if e:=os.Chmod(p,0644);e!=nil{t.Fatal(e)}
 if _,e:=privateRead(p,32);e==nil{t.Fatal("public input accepted")}
 link:=filepath.Join(dir,"link");if e:=os.Symlink(p,link);e!=nil{t.Fatal(e)}
 if _,e:=privateRead(link,32);e==nil{t.Fatal("symlink input accepted")}
 if e:=privateCreate(link,[]byte("bad"));e==nil{t.Fatal("symlink output accepted")}
}
