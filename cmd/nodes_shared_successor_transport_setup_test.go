//go:build linux

package cmd

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/base64"
 "encoding/json"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "filippo.io/age"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "golang.org/x/crypto/ssh"
)

func TestCandidatePeerCustody(t *testing.T){
 ctx:=context.Background()
 dir:=filepath.Join(t.TempDir(),"candidate")
 if _,e:=initCandidate(ctx,dir);e!=nil{t.Fatal(e)}
 node:=sharedquota.ID()
 name,e:=candidatePeerName(node,false);if e!=nil{t.Fatal(e)}
 if _,e=candidatePeerName("../escape",false);e==nil{t.Fatal("unsafe node path")}
 if _,e=candidatePeerName(node,true);e==nil{t.Fatal("ambiguous transport role")}
 replica,e:=provisionCandidatePeer(ctx,dir,managerSuccessorTransportKey);if e!=nil{t.Fatal(e)}
 pub,e:=provisionCandidatePeer(ctx,dir,name);if e!=nil{t.Fatal(e)}
 if bytes.Equal(replica.Marshal(),pub.Marshal()){t.Fatal("transport role reused key")}
 if again,x:=provisionCandidatePeer(ctx,dir,name);x!=nil||!bytes.Equal(again.Marshal(),pub.Marshal()){t.Fatal("transport retry changed identity",x)}
 key,e:=readSeed(filepath.Join(dir,managerSuccessorKey));if e!=nil{t.Fatal(e)}
 if e=verifyCandidatePeerSeal(dir,name,pub,key);e!=nil{t.Fatal(e)}
 if e=verifyCandidatePeerSeal(dir,name,replica,key);e==nil{t.Fatal("role seal accepted other key")}
 if e=os.Rename(filepath.Join(dir,name),filepath.Join(dir,name+".held"));e!=nil{t.Fatal(e)}
 if _,e=provisionCandidatePeer(ctx,dir,name);e==nil{t.Fatal("missing sealed identity regenerated")}
 if _,e=os.Lstat(filepath.Join(dir,name));!os.IsNotExist(e){t.Fatal("missing key replaced")}
 if e=os.Rename(filepath.Join(dir,name+".held"),filepath.Join(dir,name));e!=nil{t.Fatal(e)}
 if _,e=provisionCandidatePeer(ctx,dir,name);e!=nil{t.Fatal("original key rejected",e)}
 if e=os.WriteFile(filepath.Join(dir,candidateCustodyName),[]byte("{}"),0600);e!=nil{t.Fatal(e)}
 if _,e=provisionCandidatePeer(ctx,dir,managerSuccessorNodePrefix+sharedquota.ID()+".key");e==nil{t.Fatal("transport roster enlarged after custody staged")}
 if e=os.Remove(filepath.Join(dir,name+candidatePeerSealSuffix));e!=nil{t.Fatal(e)}
 if _,e=provisionCandidatePeer(ctx,dir,name);e==nil{t.Fatal("missing seal regenerated beside custody")}
}

func TestSuccessorNodeTransportOpenSSH(t *testing.T){
 if os.Getenv("ROVUNET_ISOLATED_STANDBY_SSH")!="1"{t.Skip("requires isolated OpenSSH fixture")}
 if os.Geteuid()!=0{t.Fatal("requires isolated root fixture")}
 for _,ns:=range []string{"mnt","net"}{
  own,e:=os.Readlink("/proc/self/ns/"+ns);init,x:=os.Readlink("/proc/1/ns/"+ns)
  if e!=nil||x!=nil||own==init{t.Fatal("fixture is not isolated")}
 }
 const bin="/usr/local/bin/rovunet"
 ctx,cancel:=context.WithTimeout(context.Background(),85*time.Second);defer cancel()
 t.Setenv("TMPDIR","/root")
 root:=t.TempDir();dir:=filepath.Join(root,"primary");candidate:=filepath.Join(root,"candidate")
 if e:=secureDirectory(dir);e!=nil{t.Fatal(e)}
 key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
 old:=key.Public().(ed25519.PublicKey)
 nodePub,nodeKey,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 node:=sharedquota.Node{ID:sharedquota.ID(),Host:"127.0.0.1",Port:22222,SSHKey:"/fixture/old-node-key",KnownHosts:"/fixture/old-host-pin",PublicKey:nodePub}
 l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(old)}
 if e=l.AddNode(node);e!=nil{t.Fatal(e)}
 id,e:=l.Create("fixture",10,time.Now().Add(time.Hour));if e!=nil{t.Fatal(e)}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 if e=secureDirectory(nodeRoot);e!=nil{t.Fatal(e)}
 if e=privateCreate(filepath.Join(nodeRoot,"controller.pub"),old);e!=nil{t.Fatal(e)}
 if e=privateCreate(filepath.Join(nodeRoot,"node.key"),nodeKey.Seed());e!=nil{t.Fatal(e)}
 rawConfig,e:=json.Marshal(map[string]string{"server_id":node.ID});if e!=nil{t.Fatal(e)}
 if e=privateCreate(config.DefaultConfigFile,rawConfig);e!=nil{t.Fatal(e)}
 oldTransportRaw,e:=os.ReadFile("/root/standby-wrong-key");if e!=nil{t.Fatal(e)}
 oldSigner,e:=ssh.ParsePrivateKey(oldTransportRaw);if e!=nil{t.Fatal(e)}
 oldNodeLine:=`restrict,command="/usr/local/bin/rovunet nodes agent" `+string(ssh.MarshalAuthorizedKey(oldSigner.PublicKey()))
 standbyRaw,e:=os.ReadFile("/root/standby-transport");if e!=nil{t.Fatal(e)}
 standbySigner,e:=ssh.ParsePrivateKey(standbyRaw);if e!=nil{t.Fatal(e)}
 standbyLine,e:=sharedquota.StandbyAuthorizedKeyLine(standbySigner.PublicKey());if e!=nil{t.Fatal(e)}
 general:=[]byte(oldNodeLine+standbyLine)
 if e=os.WriteFile("/root/.ssh/authorized_keys",general,0600);e!=nil{t.Fatal(e)}
 hostRaw,e:=os.ReadFile("/root/standby-host.pub");if e!=nil{t.Fatal(e)}
 host,_,_,_,e:=ssh.ParseAuthorizedKey(hostRaw);if e!=nil{t.Fatal(e)}
 run:=func(args ...string)([]byte,error){return exec.CommandContext(ctx,bin,append([]string{"nodes"},args...)...).Output()}
 successor,e:=initCandidate(ctx,candidate);if e!=nil{t.Fatal(e)}
 successorKey,e:=readSeed(filepath.Join(candidate,managerSuccessorKey));if e!=nil{t.Fatal(e)}
 output,e:=run("--dir",candidate,"standby-candidate-transport-preview","--node",node.ID,"--confirm","create-dedicated-transport")
 if e!=nil{t.Fatal("actual node transport key CLI",e)}
 transport64:=strings.TrimSpace(string(output))
 candidate64:=base64.StdEncoding.EncodeToString(successor)
 authorize:=func(id,pin string)error{
  _,e:=run("standby-node-transport-authorize-preview","--node",id,"--transport-key",pin,"--candidate-key",candidate64,"--confirm","install-dedicated-successor-node-key");return e
 }
 if e=authorize(sharedquota.ID(),transport64);e==nil{t.Fatal("different local node authorized")}
 if e=authorize(node.ID,base64.StdEncoding.EncodeToString(oldSigner.PublicKey().Marshal()));e==nil{t.Fatal("old root key reused")}
 appSSH,e:=ssh.NewPublicKey(successor);if e!=nil{t.Fatal(e)}
 if e=authorize(node.ID,base64.StdEncoding.EncodeToString(appSSH.Marshal()));e==nil{t.Fatal("application key installed as SSH key")}
 if _,e=os.Lstat(successorNodeAuthorizedKeysPath);!os.IsNotExist(e){t.Fatal("invalid inputs wrote authorization")}
 if e=authorize(node.ID,transport64);e!=nil{t.Fatal("actual node authorization CLI",e)}
 if e=authorize(node.ID,transport64);e!=nil{t.Fatal("node authorization retry",e)}
 if got,x:=os.ReadFile("/root/.ssh/authorized_keys");x!=nil||!bytes.Equal(got,general){t.Fatal("general SSH authorization changed",x)}
 peerName,e:=candidatePeerName(node.ID,false);if e!=nil{t.Fatal(e)}
 raw,e:=candidateRead(filepath.Join(candidate,peerName),128*1024);if e!=nil{t.Fatal(e)}
 signer,e:=ssh.ParsePrivateKey(raw);if e!=nil{t.Fatal(e)}
 line,e:=sharedquota.SuccessorNodeAuthorizedKeyLine(signer.PublicKey());if e!=nil{t.Fatal(e)}
 if got,x:=os.ReadFile(successorNodeAuthorizedKeysPath);x!=nil||!bytes.Equal(got,[]byte(line)){t.Fatal("node authorization was not exact",x)}
 // Positive key-only authentication, negative alternate command, PTY and
 // forwarding. This is the real fixture binary and restricted sshd.
 client,e:=ssh.Dial("tcp","127.0.0.1:22222",&ssh.ClientConfig{User:"root",Auth:[]ssh.AuthMethod{ssh.PublicKeys(signer)},HostKeyCallback:ssh.FixedHostKey(host),Timeout:5*time.Second});if e!=nil{t.Fatal(e)}
 session,e:=client.NewSession();if e!=nil{client.Close();t.Fatal(e)}
 if out,x:=session.CombinedOutput("printf FORBIDDEN_NODE_SHELL");x==nil||bytes.Contains(out,[]byte("FORBIDDEN_NODE_SHELL")){session.Close();client.Close();t.Fatal("successor key allowed shell")}
 session.Close()
 session,e=client.NewSession();if e!=nil{client.Close();t.Fatal(e)}
 if e=session.RequestPty("xterm",24,80,ssh.TerminalModes{});e==nil{session.Close();client.Close();t.Fatal("successor key allowed PTY")}
 session.Close()
 if conn,x:=client.Dial("tcp","127.0.0.1:22222");x==nil{conn.Close();client.Close();t.Fatal("successor key allowed forwarding")}
 client.Close()
 // Real terminal seal and signed node fence/prepare. Fixture old receiver
 // is root-owned; the separate dedicated-receiver fixture exercises UID separation.
 identity,e:=age.GenerateX25519Identity();if e!=nil{t.Fatal(e)}
 ackPub,ackKey,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 receiver:=sharedquota.StandbyReceiverDirectory;store:=filepath.Join(receiver,"store")
 if e=os.MkdirAll(store,0700);e!=nil{t.Fatal(e)}
 for name,data:=range map[string][]byte{"controller.pub":old,"age.key":[]byte(identity.String()+"\n"),"ack.key":ackKey.Seed()}{
  if e=privateCreate(filepath.Join(receiver,name),data);e!=nil{t.Fatal(e)}
 }
 if e=sharedquota.InitStandbyStore(store,old,identity,ackPub);e!=nil{t.Fatal(e)}
 profile:=managerStandbyProfile{Version:1,Purpose:managerStandbyPurpose,Controller:l.Controller,Recipient:identity.Recipient().String(),Standby:ackPub,Address:"127.0.0.1:22222",User:"root",HostKey:host.Marshal(),TransportKey:standbySigner.PublicKey().Marshal()}
 if e=activatePrimaryStandby(ctx,dir,profile,standbyRaw);e!=nil{t.Fatal(e)}
 if e=freezeManagerPreview(ctx,dir);e!=nil{t.Fatal(e)}
 if e=handoverManagerPreview(ctx,dir,successor);e!=nil{t.Fatal(e)}
 cp,proof,e:=sharedquota.ReadSealedStandbyHandover(store,old,identity,ackPub);if e!=nil{t.Fatal(e)}
 if cp.Ledger.Account(id).Token!=l.Account(id).Token{t.Fatal("terminal identity changed")}
 now:=time.Now()
 fence,e:=sharedquota.NewNodeFenceRequest(proof,old,node.ID,successorKey,now);if e!=nil{t.Fatal(e)}
 peer:=sharedquota.StandbySSHPeer{Address:"127.0.0.1:22222",User:"root",HostKey:host,Signer:signer}
 if _,e=sharedquota.SendSuccessorPreparation(ctx,peer,fence);e==nil{t.Fatal("node accepted unpinned proof over SSH")}
 if _,e=run("standby-node-pin-preview","--age-recipient",identity.Recipient().String(),"--ack-public-key",base64.StdEncoding.EncodeToString(ackPub),"--confirm","pin-without-promotion");e!=nil{t.Fatal("actual owner node pin",e)}
 oldPeer:=peer;oldPeer.Signer=oldSigner
 if _,e=sharedquota.SendSuccessorPreparation(ctx,oldPeer,fence);e==nil{t.Fatal("old SSH capability forwarded successor fence")}
 receipt,e:=sharedquota.SendSuccessorPreparation(ctx,peer,fence);if e!=nil{t.Fatal("actual successor node fence",e)}
 evidence:=map[string]sharedquota.NodeFenceEvidence{node.ID:{Request:fence,Receipt:receipt}}
 if e=sharedquota.VerifyAllNodeFences(cp.Ledger,proof,old,evidence,time.Now());e!=nil{t.Fatal(e)}
 intent,e:=sharedquota.NewSuccessorPrepareIntent(proof,old,successorKey,time.Now());if e!=nil{t.Fatal(e)}
 cert,e:=sharedquota.PrepareStandbySuccessor(store,old,identity,ackKey,intent,evidence,time.Now());if e!=nil{t.Fatal(e)}
 prepare,e:=sharedquota.NewNodePrepareRequest(proof,old,cert,node.ID,successorKey,time.Now());if e!=nil{t.Fatal(e)}
 reply,e:=sharedquota.SendSuccessorPreparation(ctx,peer,prepare);if e!=nil{t.Fatal("actual successor node preparation",e)}
 if e=sharedquota.VerifyAllNodePreparations(cp.Ledger,proof,old,cert,map[string]sharedquota.NodePreparedEvidence{node.ID:{Request:prepare,Receipt:reply}},time.Now());e!=nil{t.Fatal(e)}
 if _,e=sharedquota.SendSuccessorPreparation(ctx,oldPeer,prepare);e==nil{t.Fatal("old SSH capability forwarded successor preparation")}
 fmt.Println("actual pinned successor SSH fence and preparation verified")
}
