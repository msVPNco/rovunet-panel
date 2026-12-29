package handlers

import (
 "context"
 "crypto/x509"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestSharedQuotaNativeServiceJournal(t *testing.T){
 root:=t.TempDir();dir:=filepath.Join(root,"private")
 receipt:=filepath.Join(root,"receipt.json")
 file:=exactNativeFile{filepath.Join(dir,"Caddyfile"),[]byte("exact dedicated file\n"),0600}
 if e:=nativeDirectory(dir,true);e!=nil{t.Fatal(e)}
 if _,_,e:=nativeServiceState(receipt,"fixture",[]exactNativeFile{file},[]string{dir});e==nil{t.Fatal("unreceipted directory adopted")}
 if e:=os.Remove(dir);e!=nil{t.Fatal(e)}
 plan,existing,e:=nativeServiceState(receipt,"fixture",[]exactNativeFile{file},[]string{dir})
 if e!=nil||existing||plan.Phase!="planned"{t.Fatal("bad fresh plan",e)}
 if e=persistNativeServiceState(receipt,plan);e!=nil{t.Fatal(e)}
 if e=nativeDirectory(dir,true);e!=nil{t.Fatal(e)}
 if e=ensureExactNativeFile(file,true);e!=nil{t.Fatal(e)}
 before,e:=os.Stat(file.Path);if e!=nil{t.Fatal(e)}
 got,existing,e:=nativeServiceState(receipt,"fixture",[]exactNativeFile{file},[]string{dir})
 if e!=nil||!existing||got.Phase!="planned"{t.Fatal("journal not resumable",e)}
 if e=ensureExactNativeFile(file,true);e!=nil{t.Fatal(e)}
 after,e:=os.Stat(file.Path);if e!=nil||!os.SameFile(before,after){t.Fatal("retry replaced inode",e)}
 changed:=file;changed.Body=[]byte("foreign")
 if _,_,e=nativeServiceState(receipt,"fixture",[]exactNativeFile{changed},[]string{dir});e==nil{t.Fatal("receipt mismatch accepted")}
 if e=ensureExactNativeFile(changed,true);e==nil{t.Fatal("foreign bytes overwritten")}
 if e=exactNativeRead(file);e!=nil{t.Fatal("original changed",e)}
 plan.Phase="installed";if e=persistNativeServiceState(receipt,plan);e!=nil{t.Fatal(e)}
 if e=os.Remove(file.Path);e!=nil{t.Fatal(e)}
 if e=ensureExactNativeFile(file,false);e==nil{t.Fatal("missing installed file recreated")}
 if _,e=os.Lstat(file.Path);!os.IsNotExist(e){t.Fatal("missing file modified")}
 if e=os.Symlink(receipt,file.Path);e!=nil{t.Fatal(e)}
 if e=ensureExactNativeFile(file,true);e==nil{t.Fatal("symbolic link accepted")}
 if e=os.Chmod(dir,0755);e!=nil{t.Fatal(e)}
 if e=nativeDirectory(dir,true);e==nil{t.Fatal("nonprivate directory accepted")}
}

func TestSharedQuotaNativeUnitOwnership(t *testing.T){
 name:="rovunet-vless.service";path:="/etc/systemd/system/"+name
 active:="Id="+name+"\nLoadState=loaded\nFragmentPath="+path+"\nDropInPaths=\n"
 missing:="Id="+name+"\nLoadState=not-found\nFragmentPath=\nDropInPaths=\n"
 if e:=nativeUnitIdentity(active,name,path,false,false);e!=nil{t.Fatal(e)}
 if e:=nativeUnitIdentity(missing,name,path,true,true);e!=nil{t.Fatal(e)}
 for _,row:=range []struct{raw string;allow,require bool}{
  {active,true,true},{missing,false,false},
  {strings.Replace(active,path,"/usr/lib/systemd/system/"+name,1),true,false},
  {strings.Replace(active,"DropInPaths=","DropInPaths=/etc/override.conf",1),true,false},
  {strings.Replace(active,"Id="+name,"Id=other.service",1),true,false},
  {active+"Id="+name+"\n",true,false},
 }{if e:=nativeUnitIdentity(row.raw,name,path,row.allow,row.require);e==nil{t.Fatal("unsafe unit identity accepted",row.raw)}}
}

func TestSharedQuotaNativeFrontTLSHandshake(t *testing.T){
 srv:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(http.StatusNoContent)}))
 defer srv.Close()
 cert:=srv.Certificate()
 host:=""
 for _,dns:=range cert.DNSNames{if !strings.Contains(dns,"*"){host=dns;break}}
 if host==""{if len(cert.IPAddresses)==0{t.Fatal("fixture certificate has no SAN")};host=cert.IPAddresses[0].String()}
 roots:=x509.NewCertPool();roots.AddCert(cert)
 addr:=srv.Listener.Addr().String()
 if e:=verifyPublicTLSAt(context.Background(),addr,host,roots);e!=nil{t.Fatal("valid signed TLS handshake rejected",e)}
 if e:=verifyPublicTLSAt(context.Background(),addr,"unrelated.invalid",roots);e==nil{t.Fatal("wrong TLS hostname accepted")}
 if e:=verifyPublicTLSAt(context.Background(),addr,host,x509.NewCertPool());e==nil{t.Fatal("untrusted TLS accepted")}
}
