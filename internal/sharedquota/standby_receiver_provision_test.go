//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/base64"
 "encoding/json"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "filippo.io/age"
 "golang.org/x/crypto/ssh"
)

func TestStandbyReceiverProvisionRecovery(t *testing.T){
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 controller,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 transportPub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 transport,e:=ssh.NewPublicKey(transportPub);if e!=nil{t.Fatal(e)}
 controllerSSH,e:=ssh.NewPublicKey(controller);if e!=nil{t.Fatal(e)}
 if _,e=ProvisionStandbyReceiver(dir,controller,controllerSSH);e==nil{t.Fatal("controller transport reused")}
 names,e:=os.ReadDir(dir);if e!=nil||len(names)!=0{t.Fatal("invalid input published receiver intent",e)}
 // Simulate crash with the exact durable private draft, before identity files.
 identity,e:=age.GenerateX25519Identity();if e!=nil{t.Fatal(e)}
 ackPub,ack,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 d:=standbyReceiverDraft{Pins:StandbyReceiverPins{Version:1,Purpose:receiverProvisionPurpose,Controller:controller,Recipient:identity.Recipient().String(),ACKPublicKey:ackPub,TransportKey:transport.Marshal()},AgeIdentity:identity.String(),ACKSeed:ack.Seed()}
 raw,e:=json.Marshal(d);if e!=nil{t.Fatal(e)}
 f,e:=lockStandbyStore(dir);if e!=nil{t.Fatal(e)}
 e=publishStandbyRaw(f,receiverDraftName,raw,false);f.Close();if e!=nil{t.Fatal(e)}
 wrong,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 if _,e=ProvisionStandbyReceiver(dir,wrong,transport);e==nil{t.Fatal("staged controller changed")}
 p,e:=ProvisionStandbyReceiver(dir,controller,transport);if e!=nil||p.Recipient!=d.Pins.Recipient||!bytes.Equal(p.ACKPublicKey,ackPub){t.Fatal("draft recovery regenerated identity",e)}
 if _,e=os.Lstat(filepath.Join(dir,receiverDraftName));!os.IsNotExist(e){t.Fatal("private draft not removed")}
 if _,e=ProvisionStandbyReceiver(dir,controller,transport);e!=nil{t.Fatal("setup retry",e)}
 path:=filepath.Join(dir,"store",standbyStateName)
 if e=os.Remove(path);e!=nil{t.Fatal(e)}
 if _,e=ProvisionStandbyReceiver(dir,controller,transport);e==nil{t.Fatal("initialized empty highwater recreated")}
 if _,e=os.Lstat(path);!os.IsNotExist(e){t.Fatal("highwater recreated")}
}

func TestStandbyDedicatedReceiverOpenSSH(t *testing.T){
 if os.Getenv("ROVUNET_ISOLATED_STANDBY_SSH")!="1"{t.Skip("requires isolated SSH fixture")}
 if os.Geteuid()!=0{t.Fatal("requires isolated root fixture")}
 for _,ns:=range []string{"mnt","net"}{
  own,e:=os.Readlink("/proc/self/ns/"+ns);initial,x:=os.Readlink("/proc/1/ns/"+ns)
  if e!=nil||x!=nil||own==initial{t.Fatal("fixture not isolated")}
 }
 const bin="/usr/local/bin/rovunet"
 const account="rovunet-standby"
 const authPath="/etc/ssh/rovunet-standby-authorized_keys"
 controller,key,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 signer:=standbyFixtureSSHKey(t,"/root/standby-transport")
 wrongSigner:=standbyFixtureSSHKey(t,"/root/standby-wrong-key")
 host:=standbyFixtureSSHKey(t,"/root/standby-host").PublicKey()
 controller64:=base64.StdEncoding.EncodeToString(controller)
 transport64:=base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal())
 wrong64:=base64.StdEncoding.EncodeToString(wrongSigner.PublicKey().Marshal())
 ctx,cancel:=context.WithTimeout(context.Background(),85*time.Second);defer cancel()
 setup:=func(controller,transport string)(StandbyReceiverPins,error){
  var p StandbyReceiverPins
  c:=exec.CommandContext(ctx,"runuser","-u",account,"--",bin,"standby-receiver-setup-preview","--controller-key",controller,"--transport-key",transport,"--confirm","create-dedicated-receiver")
  c.Dir="/var/lib/rovunet/standby-home"
  out,e:=c.Output();if e!=nil{return p,e}
  e=json.Unmarshal(out,&p);return p,e
 }
 if e=exec.CommandContext(ctx,bin,"standby-receiver-setup-preview","--controller-key",controller64,"--transport-key",transport64,"--confirm","create-dedicated-receiver").Run();e==nil{t.Fatal("root receiver setup accepted")}
 p,e:=setup(controller64,transport64);if e!=nil{t.Fatal("dedicated local receiver setup",e)}
 if !bytes.Equal(p.Controller,controller)||!bytes.Equal(p.TransportKey,signer.PublicKey().Marshal()){t.Fatal("wrong public pins")}
 if again,x:=setup(controller64,transport64);x!=nil||again.Recipient!=p.Recipient||!bytes.Equal(again.ACKPublicKey,p.ACKPublicKey){t.Fatal("setup retry changed identity",x)}
 if _,e=setup(controller64,wrong64);e==nil{t.Fatal("receiver transport re-pinned")}
 authorize:=func(pin string)error{return exec.CommandContext(ctx,bin,"standby-receiver-authorize-preview","--transport-key",pin,"--confirm","install-dedicated-ssh-key").Run()}
 if e=authorize(transport64);e!=nil{t.Fatal("restricted key installation",e)}
 if e=authorize(transport64);e!=nil{t.Fatal("exact authorization retry",e)}
 if e=authorize(wrong64);e==nil{t.Fatal("restricted key replaced")}
 expected,e:=StandbyAuthorizedKeyLine(signer.PublicKey());if e!=nil{t.Fatal(e)}
 actual,e:=os.ReadFile(authPath);if e!=nil||!bytes.Equal(actual,[]byte(expected)){t.Fatal("dedicated authorization line changed",e)}
 if e=exec.CommandContext(ctx,"runuser","-u",account,"--","/usr/bin/touch",authPath).Run();e==nil{t.Fatal("receiver could modify administrator SSH authorization")}
 recipient,e:=age.ParseX25519Recipient(p.Recipient);if e!=nil{t.Fatal(e)}
 peer:=StandbySSHPeer{Address:"127.0.0.1:22222",User:account,HostKey:host,Signer:signer}
 l:=&Ledger{Version:1,Controller:BindingID(controller)}
 id,e:=l.Create("fixture",10,time.Now().Add(time.Hour));if e!=nil{t.Fatal(e)}
 wire,digest,e:=SealStandbyCheckpoint(l,key,recipient,1,"");if e!=nil{t.Fatal(e)}
 send:=func(peer StandbySSHPeer)([]byte,error){return SendStandbyCheckpoint(ctx,peer,controller,recipient,ed25519.PublicKey(p.ACKPublicKey),1,"",digest,wire)}
 bad:=peer;bad.Signer=wrongSigner
 if _,e=send(bad);e==nil{t.Fatal("foreign SSH key accepted")}
 ack,e:=send(peer);if e!=nil{t.Fatal("dedicated OpenSSH checkpoint",e)}
 if e=VerifyStandbyACK(ack,controller,recipient,ed25519.PublicKey(p.ACKPublicKey),1,"",digest);e!=nil{t.Fatal(e)}
 if retry,x:=send(peer);x!=nil||!bytes.Equal(retry,ack){t.Fatal("exact ACK retry",x)}
 // Confirm durable escrow/account identity from the isolated receiver only.
 raw,e:=os.ReadFile(filepath.Join(StandbyReceiverDirectory,"store",standbyStateName));if e!=nil{t.Fatal(e)}
 var record standbyRecord
 if !standbyCanonical(raw,&record)||record.Sequence!=1||record.Digest!=digest{t.Fatal("receiver highwater not durable")}
 identityRaw,e:=os.ReadFile(filepath.Join(StandbyReceiverDirectory,"age.key"));if e!=nil{t.Fatal(e)}
 identity,e:=age.ParseX25519Identity(strings.TrimSpace(string(identityRaw)));if e!=nil{t.Fatal(e)}
 cp,e:=OpenStandbyCheckpoint(record.Wire,controller,identity,1,"")
 if e!=nil||cp.Ledger.Account(id).Token!=l.Account(id).Token||cp.Ledger.Account(id).AvailableGB()!=10{t.Fatal("receiver ledger lost identity or quota",e)}
 readyPath:=filepath.Join(StandbyReceiverDirectory,receiverReadyName)
 if e=os.Rename(readyPath,readyPath+".held");e!=nil{t.Fatal(e)}
 if _,e=send(peer);e==nil{t.Fatal("missing setup seal accepted by non-root receiver")}
 if _,e=setup(controller64,transport64);e==nil{t.Fatal("missing setup seal regenerated")}
 if e=os.Rename(readyPath+".held",readyPath);e!=nil{t.Fatal(e)}
 client,e:=peer.connect(ctx);if e!=nil{t.Fatal(e)};defer client.Close()
 session,e:=client.NewSession();if e!=nil{t.Fatal(e)}
 if output,x:=session.CombinedOutput("printf FORBIDDEN_SHELL");x==nil||bytes.Contains(output,[]byte("FORBIDDEN_SHELL")){session.Close();t.Fatal("dedicated key executed arbitrary shell")};session.Close()
 session,e=client.NewSession();if e!=nil{t.Fatal(e)}
 if x:=session.RequestPty("xterm",24,80,ssh.TerminalModes{});x==nil{session.Close();t.Fatal("dedicated key allocated PTY")};session.Close()
 if conn,x:=client.Dial("tcp","127.0.0.1:22222");x==nil{conn.Close();t.Fatal("dedicated key permitted forwarding")}
}
