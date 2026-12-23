package vpsbootstrap

import (
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/rsa"
 "encoding/base64"
 "net"
 "strings"
 "testing"
 "time"

 "golang.org/x/crypto/ssh"
)
func TestManagementKeyPayload(t *testing.T){
 pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 key,e:=ssh.NewPublicKey(pub);if e!=nil{t.Fatal(e)}
 payload,e:=managementPayload(key);if e!=nil{t.Fatal(e)}
 if payload!="RV_KEY='"+base64.StdEncoding.EncodeToString(key.Marshal())+"'\n"+managementScript{t.Fatal("not canonical public-key-only payload")}
 if !strings.Contains(payload,`restrict,command="/usr/local/bin/rovunet nodes agent"`){t.Fatal("forced command missing")}
 other,e:=rsa.GenerateKey(rand.Reader,2048);if e!=nil{t.Fatal(e)}
 otherKey,e:=ssh.NewPublicKey(&other.PublicKey);if e!=nil{t.Fatal(e)}
 if _,e=managementPayload(otherKey);e==nil{t.Fatal("wrong key algorithm accepted")}
 if _,e=managementPayload(nil);e==nil{t.Fatal("missing key accepted")}
}

func TestManagementKeyVerifiedSSHExchange(t *testing.T){
 pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 key,e:=ssh.NewPublicKey(pub);if e!=nil{t.Fatal(e)}
 payload,e:=managementPayload(key);if e!=nil{t.Fatal(e)}
 f:=fixtureWithPayload(t,"","installed\n",0,payload)
 e=withVerifiedClient(context.Background(),f.addr,func(fp string)(bool,error){return fp==f.fingerprint,nil},func()(string,error){return "fixture-only",nil},time.Second*15,func(client *ssh.Client,raw net.Conn)error{
  retry,e:=installManagementKey(client,raw,key)
  if retry{t.Error("wrong retry status")}
  return e
 })
 if e!=nil||f.passwords.Load()!=1||f.prepares.Load()!=1||!f.payloadOK.Load(){t.Fatal("verified key exchange failed",e)}
}
