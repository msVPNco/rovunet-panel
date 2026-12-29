package vpsbootstrap

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/base64"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/federation"
 "golang.org/x/crypto/ssh"
)

func TestCompatibleEnrollmentSequence(t *testing.T){
 for _,fail:=range []string{"","digest","ready","identity","proof","key","install"}{
  t.Run("stage-"+fail,func(t *testing.T){
   cp,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
   np,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
   pub,e:=ssh.NewPublicKey(np);if e!=nil{t.Fatal(e)}
   digest:=strings.Repeat("a",64);id:=strings.Repeat("a",32)
   if !federation.ID(id){t.Fatal("fixture ID")}
   var steps []string
   run:=func(c string,input []byte,limit int)([]byte,error){
    switch c{
    case candidateDigestCommand:steps=append(steps,"digest");if fail=="digest"{return []byte("wrong\n"),nil};return []byte(digest+"\n"),nil
    case candidateReadyCommand:steps=append(steps,"ready");if fail=="ready"{return nil,errors.New("not ready")};return []byte("ready\n"),nil
    case "/usr/local/bin/rovunet nodes node-init --controller-key "+base64.StdEncoding.EncodeToString(cp):
     steps=append(steps,"identity");if fail=="identity"{return []byte("invalid\n"),nil};return []byte("node_id: "+id+" public_key: "+base64.StdEncoding.EncodeToString(np)+"\n"),nil
    case candidateAgentCommand:steps=append(steps,"proof");if fail=="proof"{return nil,errors.New("refused")};if string(input)!="challenge"||limit!=16384{t.Fatal("unexpected proof exchange")};return []byte("answer"),nil
    default:t.Fatal("unexpected remote command",c);return nil,nil
    }
   }
   proof:=func(node CompatibleNode,agent func([]byte)([]byte,error))error{
    if node.ID!=id{t.Fatal("node identity mismatch")}
    b,e:=agent([]byte("challenge"));if e!=nil{return e};if string(b)!="answer"{return errors.New("bad answer")};return nil
   }
   result,e:=prepareCompatible(run,digest,cp,proof,func()(ssh.PublicKey,error){steps=append(steps,"key");if fail=="key"{return nil,errors.New("key failure")};return pub,nil},
    func(k ssh.PublicKey)error{steps=append(steps,"install");if k==nil||!bytes.Equal(k.Marshal(),pub.Marshal()){t.Fatal("wrong public key")};if fail=="install"{return errors.New("install refused")};return nil})
   all:=[]string{"digest","ready","identity","proof","key","install"}
   if fail==""{if e!=nil||result.ID!=id||!reflect.DeepEqual(steps,all){t.Fatal(result,e,steps)};return}
   for i,x:=range all{if x==fail{all=all[:i+1];break}}
   if e==nil||!reflect.DeepEqual(steps,all){t.Fatal("failure did not stop sequence",e,steps,all)}
  })
 }
}
