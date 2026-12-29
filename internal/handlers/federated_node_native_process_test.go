package handlers

import (
 "strings"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
)
func TestSharedQuotaNativeProcessRequiresActualStrictArguments(t *testing.T){
 c:=freshSharedQuotaConfig(t);native:=c.GetTunnel("vless");b:=config.CanonicalFederationPool(c.Path(),c.ServerID)
 args:=[]string{"/usr/local/bin/rovunet","vless","serve","--listen","127.0.0.1:2053","--path",native.VLESS.Path,"--secret-file",native.VLESS.SecretFile,"--users-file",c.Path(),"--block-ports",native.VLESS.ResolvedBlockPorts(),"--preview-quota-directory",b.Directory,"--preview-quota-id",b.Store}
 wire:=func(a []string)[]byte{return []byte(strings.Join(a,"\x00")+"\x00")}
 if e:=verifyNativeProcessArgs(wire(args),c,native,b);e!=nil{t.Fatal(e)}
 if e:=verifyNativeProcessArgs(wire(args[:len(args)-4]),c,native,b);e==nil{t.Fatal("old non-SQL unit accepted")}
 wrong:=append([]string(nil),args...);wrong[len(wrong)-1]="other"
 if e:=verifyNativeProcessArgs(wire(wrong),c,native,b);e==nil{t.Fatal("wrong store accepted")}
 wrong=append([]string(nil),args...);wrong[4]="0.0.0.0:2053"
 if e:=verifyNativeProcessArgs(wire(wrong),c,native,b);e==nil{t.Fatal("public native listener accepted")}
 if e:=verifyNativeProcessArgs(wire(append(args,"--allow-private","true")),c,native,b);e==nil{t.Fatal("additional override accepted")}
}
