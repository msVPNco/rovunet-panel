package vpsbootstrap

import (
 "crypto/ed25519"
 "crypto/rand"
 "encoding/base64"
 "errors"
 "reflect"
 "strings"
 "testing"
 "time"

 "golang.org/x/crypto/ssh"
)

func TestNativeBootstrapInput(t *testing.T){
 good:=NativeBootstrapRequest{IP:" 11.0.0.1 ",Domain:"VPS.Example.COM",ACMEEmail:"owner+vps@example.com"}
 normalized,e:=good.canonical();if e!=nil{t.Fatal(e)}
 expected:="/usr/local/bin/rovunet nodes prepare-native-config --domain 'vps.example.com' --ip '11.0.0.1' --acme-email 'owner+vps@example.com'"
 if nativeConfigCommand(normalized)!=expected{t.Fatal("unexpected command rendering")}
 if _,e=(NativeBootstrapRequest{"2001:4860::1","node.example.com","owner@example.com"}).canonical();e!=nil{t.Fatal("IPv6 rejected",e)}
 for _,bad:=range []NativeBootstrapRequest{
  {"127.0.0.1","vps.example.com","owner@example.com"},
  {"192.168.1.1","vps.example.com","owner@example.com"},
  {"100.64.1.1","vps.example.com","owner@example.com"},
  {"11.0.0.1:22","vps.example.com","owner@example.com"},
  {"11.0.0.1","vps.example.com;id","owner@example.com"},
  {"11.0.0.1","vps.example.com'","owner@example.com"},
  {"11.0.0.1","-node.example.com","owner@example.com"},
  {"11.0.0.1","11.0.0.1","owner@example.com"},
  {"11.0.0.1","vps.example.com","owner@example.com\ncommand"},
  {"11.0.0.1","vps.example.com","owner$(id)@example.com"},
  {"11.0.0.1","vps.example.com","owner@example.com'"},
 }{if _,e=bad.canonical();e==nil{t.Fatal("unsafe or unsupported input accepted",bad)}}
 if nativeCommandTimeout(nativeEngineCommand)<=25*time.Second||nativeCommandTimeout(nativeWaitReadyCommand)<=120*time.Second{t.Fatal("stage deadline does not cover bounded operation")}
}

func TestNativeBootstrapSequence(t *testing.T){
 cp,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 np,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 pub,e:=ssh.NewPublicKey(np);if e!=nil{t.Fatal(e)}
 digest,id:=strings.Repeat("a",64),strings.Repeat("a",32)
 input:=NativeBootstrapRequest{"11.0.0.1","vps.example.com","owner@example.com"}
 commands:=[]struct{stage,command,output string}{
  {"digest",candidateDigestCommand,digest+"\n"},
  {"config",nativeConfigCommand(input),"dedicated native configuration prepared; quota binding, engine, services and verified TLS still required\n"},
  {"pool",nativePoolCommand,"dedicated finite quota pool bound; regenerate native service before enrollment\n"},
  {"engine",nativeEngineCommand,"reviewed naive runtime prepared; services and TLS not started\n"},
  {"activate",nativeStartCommand,"dedicated native services active; public TLS readiness still required before enrollment\n"},
  {"tls",nativeWaitReadyCommand,"ready\n"},
  {"digest-again",candidateDigestCommand,digest+"\n"},
  {"ready-again",candidateReadyCommand,"ready\n"},
  {"identity","/usr/local/bin/rovunet nodes node-init --controller-key "+base64.StdEncoding.EncodeToString(cp),"node_id: "+id+" public_key: "+base64.StdEncoding.EncodeToString(np)+"\n"},
  {"proof",candidateAgentCommand,"proof-answer"},
 }
 // Every failed/malformed stage stops all subsequent operations, including
 // node initialization, restricted-key installation and enrollment.
 var all []string
 for _,stage:=range commands{all=append(all,stage.stage)}
 all=append(all,"key","install")
 for _,fail:=range append([]string{"","retry"},all...){
  t.Run("stage-"+fail,func(t *testing.T){
   var steps []string
   i:=0
   run:=func(command string,raw []byte,limit int)([]byte,error){
    if i>=len(commands)||command!=commands[i].command{t.Fatalf("unexpected command at %d: %s",i,command)}
    stage:=commands[i];i++;steps=append(steps,stage.stage)
    if stage.stage=="proof"&&(string(raw)!="challenge"||limit!=16384){t.Fatal("proof protocol changed")}
    if stage.stage!="proof"&&len(raw)!=0{t.Fatal("unexpected command input")}
    if stage.stage==fail{return []byte("unexpected\n"),nil}
    if fail=="retry"&&stage.stage=="config"{return []byte("dedicated native configuration verified; no changes made\n"),nil}
    return []byte(stage.output),nil
   }
   proof:=func(node CompatibleNode,agent func([]byte)([]byte,error))error{
    if node.ID!=id{t.Fatal("unexpected node identity")}
    raw,e:=agent([]byte("challenge"));if e!=nil||string(raw)!="proof-answer"{return errors.New("bad signed proof")}
    return nil
   }
   result,e:=prepareNativeCompatible(run,input,digest,cp,proof,func()(ssh.PublicKey,error){steps=append(steps,"key");if fail=="key"{return nil,errors.New("key failure")};return pub,nil},
    func(k ssh.PublicKey)error{steps=append(steps,"install");if k==nil||string(k.Marshal())!=string(pub.Marshal()){t.Fatal("unexpected management key")};if fail=="install"{return errors.New("installation refused")};return nil})
   if fail==""||fail=="retry"{
    if e!=nil||result.ID!=id||!reflect.DeepEqual(steps,all){t.Fatal("valid sequence failed",e,steps)}
    return
   }
   j:=0;for ;j<len(all)&&all[j]!=fail;j++{}
   if e==nil||result.ID!=""||!reflect.DeepEqual(steps,all[:j+1]){t.Fatal("failure didn't stop sequence",e,steps)}
  })
 }
 // Invalid input/digest must fail before any remote command.
 badRun:=func(string,[]byte,int)([]byte,error){t.Fatal("remote command before validation");return nil,nil}
 if _,e=prepareNativeCompatible(badRun,NativeBootstrapRequest{"11.0.0.1","x;bad","x@example.com"},digest,cp,func(CompatibleNode,func([]byte)([]byte,error))error{return nil},func()(ssh.PublicKey,error){return pub,nil},func(ssh.PublicKey)error{return nil});e==nil{t.Fatal("invalid input accepted")}
}
