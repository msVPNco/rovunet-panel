//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/http"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "syscall"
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
 multi:=os.Getenv("ROVUNET_ISOLATED_STANDBY_MULTI")=="1"
 deadline:=85*time.Second
 if multi{deadline=135*time.Second}
 ctx,cancel:=context.WithTimeout(context.Background(),deadline);defer cancel()
 setup:=func(controller,transport string)(StandbyReceiverPins,error){
  var p StandbyReceiverPins
  c:=exec.CommandContext(ctx,"runuser","-u",account,"--",bin,"standby-receiver-setup-preview","--controller-key",controller,"--transport-key",transport,"--confirm","create-dedicated-receiver")
  c.Dir="/var/lib/rovunet/standby-home"
  out,e:=c.Output();if e!=nil{return p,e}
  e=json.Unmarshal(out,&p);return p,e
 }
 if e=exec.CommandContext(ctx,bin,"standby-receiver-setup-preview","--controller-key",controller64,"--transport-key",transport64,"--confirm","create-dedicated-receiver").Run();e==nil{t.Fatal("root receiver setup accepted")}
 p,e:=setup(controller64,transport64);if e!=nil{t.Fatal("dedicated local receiver setup",e)}
 // A receiver-only host must not accidentally create a second canonical
 // ordinary manager. Both /var/lib and the receiver are private fixtures.
 if out,x:=exec.CommandContext(ctx,bin,"nodes","init").CombinedOutput();x==nil||!bytes.Contains(out,[]byte("local standby receiver exists")){t.Fatal("ordinary init was not blocked by receiver role",x)}
 for _,name:=range []string{"manager.key","ledger.json"}{
  if _,x:=os.Lstat(filepath.Join("/var/lib/rovunet-quota/federation-manager",name));!os.IsNotExist(x){t.Fatal("receiver-only init created manager authority",name,x)}
 }
 if !bytes.Equal(p.Controller,controller)||!bytes.Equal(p.TransportKey,signer.PublicKey().Marshal()){t.Fatal("wrong public pins")}
 if again,x:=setup(controller64,transport64);x!=nil||again.Recipient!=p.Recipient||!bytes.Equal(again.ACKPublicKey,p.ACKPublicKey){t.Fatal("setup retry changed identity",x)}
 if _,e=setup(controller64,wrong64);e==nil{t.Fatal("receiver transport re-pinned")}
 status:=func(uid,command string)(ReplicaLocalStatus,error){
  var st ReplicaLocalStatus
  c:=exec.CommandContext(ctx,"runuser","-u",uid,"--",bin,command)
  raw,e:=c.Output();if e!=nil{return st,e}
  if len(raw)>256{return st,errors.New("oversize replica metadata")}
  e=Strict(raw,&st);return st,e
 }
 if st,x:=status(account,"standby-receiver-status-local");x!=nil||st.Sequence!=0||st.CommitUnix!=0{t.Fatal("initial receiver metadata",st,x)}
 if _,x:=exec.CommandContext(ctx,bin,"standby-receiver-status-local").Output();x==nil{t.Fatal("root receiver status helper accepted")}
 if _,x:=status(account,"standby-genesis-status-local");x==nil{t.Fatal("foreign UID status accepted")}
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
 type nodeFixture struct{n Node;base,pid string;host ssh.PublicKey;legacy ssh.Signer;next ssh.Signer}
 var nodes []nodeFixture
 if multi{
  own,x:=os.Readlink("/proc/self/ns/mnt");if x!=nil{t.Fatal(x)}
  seen:=map[string]bool{own:true}
  for i:=1;i<=2;i++{
   base:=fmt.Sprintf("/root/fixture-node-%d",i)
   pid,x:=os.ReadFile(filepath.Join(base,"pid"));if x!=nil{t.Fatal(x)}
   proc:=filepath.Join("/proc",strings.TrimSpace(string(pid)),"ns/mnt")
   ns,x:=os.Readlink(proc);if x!=nil||seen[ns]{t.Fatal("node mount identities not independent",x)};seen[ns]=true
   pub,priv,x:=ed25519.GenerateKey(rand.Reader);if x!=nil{t.Fatal(x)}
   n:=Node{ID:ID(),Host:"127.0.0.1",Port:22222+i,SSHKey:"/fixture/old-node-key",KnownHosts:"/fixture/old-host-pin",PublicKey:pub}
   if x=l.AddNode(n);x!=nil{t.Fatal(x)}
   root:=filepath.Join(base,"quota","federation-node")
   if x=os.Mkdir(root,0700);x!=nil{t.Fatal(x)}
   cfg,x:=json.Marshal(map[string]string{"server_id":n.ID});if x!=nil{t.Fatal(x)}
   for path,data:=range map[string][]byte{filepath.Join(root,"controller.pub"):controller,filepath.Join(root,"node.key"):priv.Seed(),filepath.Join(base,"etc","rovunet","config.json"):cfg}{
    if x=os.WriteFile(path,data,0600);x!=nil{t.Fatal(x)}
   }
   nodes=append(nodes,nodeFixture{n:n,base:base,pid:strings.TrimSpace(string(pid)),host:standbyFixtureSSHKey(t,filepath.Join(base,"host")).PublicKey(),legacy:standbyFixtureSSHKey(t,filepath.Join(base,"legacy"))})
  }
 }
 nodeLocal:=func(n nodeFixture,args ...string)error{
  return exec.CommandContext(ctx,"nsenter",append([]string{"--mount=/proc/"+n.pid+"/ns/mnt","--",bin,"nodes"},args...)...).Run()
 }
 markerExists:=func(n nodeFixture,name string,want bool){
  t.Helper();_,x:=os.Lstat(filepath.Join(n.base,"quota","federation-node",name))
  if (want&&x!=nil)||(!want&&!os.IsNotExist(x)){t.Fatal("unexpected durable node marker",name,want,x)}
 }
 id,e:=l.Create("fixture",10,time.Now().Add(time.Hour));if e!=nil{t.Fatal(e)}
 for _,n:=range nodes{if _,e=l.Allocate(id,n.n.ID,2,time.Now());e!=nil{t.Fatal(e)}}
 wire,digest,e:=SealStandbyCheckpoint(l,key,recipient,1,"");if e!=nil{t.Fatal(e)}
 send:=func(peer StandbySSHPeer)([]byte,error){return SendStandbyCheckpoint(ctx,peer,controller,recipient,ed25519.PublicKey(p.ACKPublicKey),1,"",digest,wire)}
 bad:=peer;bad.Signer=wrongSigner
 if _,e=send(bad);e==nil{t.Fatal("foreign SSH key accepted")}
 ack,e:=send(peer);if e!=nil{t.Fatal("dedicated OpenSSH checkpoint",e)}
 if e=VerifyStandbyACK(ack,controller,recipient,ed25519.PublicKey(p.ACKPublicKey),1,"",digest);e!=nil{t.Fatal(e)}
 if retry,x:=send(peer);x!=nil||!bytes.Equal(retry,ack){t.Fatal("exact ACK retry",x)}
 if st,x:=status(account,"standby-receiver-status-local");x!=nil||st.Sequence!=1||st.CommitUnix<=0{t.Fatal("verified receiver metadata",st,x)}
 // Confirm durable escrow/account identity from the isolated receiver only.
 raw,e:=os.ReadFile(filepath.Join(StandbyReceiverDirectory,"store",standbyStateName));if e!=nil{t.Fatal(e)}
 var record standbyRecord
 if !standbyCanonical(raw,&record)||record.Sequence!=1||record.Digest!=digest{t.Fatal("receiver highwater not durable")}
 identityRaw,e:=os.ReadFile(filepath.Join(StandbyReceiverDirectory,"age.key"));if e!=nil{t.Fatal(e)}
 identity,e:=age.ParseX25519Identity(strings.TrimSpace(string(identityRaw)));if e!=nil{t.Fatal(e)}
 cp,e:=OpenStandbyCheckpoint(record.Wire,controller,identity,1,"")
 if e!=nil||cp.Ledger.Account(id).Token!=l.Account(id).Token||cp.Ledger.Account(id).AvailableGB()!=l.Account(id).AvailableGB(){t.Fatal("receiver ledger lost identity or quota",e)}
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
 // Root candidate has independent old pins, but never reads/copies the
 // receiver's private identities in the ceremony. The receiver's own UID
 // retains the only preparation journal and signs the exact certificate.
 session,e=client.NewSession();if e!=nil{t.Fatal(e)}
 if output,x:=session.CombinedOutput(bin+" standby-receiver-ceremony-local");x==nil||bytes.Contains(output,[]byte(l.Account(id).Token)){session.Close();t.Fatal("SSH capability exposed local receiver ceremony")};session.Close()
 candidate:=filepath.Join(t.TempDir(),"candidate")
 runCandidate:=func(phase,confirm string)([]byte,error){return exec.CommandContext(ctx,bin,"nodes","--dir",candidate,"standby-candidate-"+phase+"-preview","--confirm",confirm).Output()}
 candidateOutput,e:=runCandidate("init","create-candidate-key-only");if e!=nil{t.Fatal("candidate init",e)}
 successor,e:=base64.StdEncoding.DecodeString(strings.TrimSpace(string(candidateOutput)));if e!=nil||len(successor)!=ed25519.PublicKeySize{t.Fatal("candidate public key unavailable")}
 runTransport:=func(args ...string)([]byte,error){return exec.CommandContext(ctx,bin,append([]string{"nodes","--dir",candidate,"standby-candidate-transport-preview","--confirm","create-dedicated-transport"},args...)...).Output()}
 transportOutput,e:=runTransport("--replica");if e!=nil{t.Fatal("candidate replica transport setup",e)}
 newTransport64:=strings.TrimSpace(string(transportOutput))
 if again,x:=runTransport("--replica");x!=nil||!bytes.Equal(again,transportOutput){t.Fatal("candidate transport retry changed public key",x)}
 // Fixture-only read of private key to exercise the exact real SSH peer.
 newTransportSigner:=standbyFixtureSSHKey(t,filepath.Join(candidate,"successor-replica.key"))
 if base64.StdEncoding.EncodeToString(newTransportSigner.PublicKey().Marshal())!=newTransport64{t.Fatal("transport public output mismatch")}
 const genesisAccount="rovunet-genesis"
 oldJSON,e:=json.Marshal(p);if e!=nil{t.Fatal(e)}
 old64:=base64.StdEncoding.EncodeToString(oldJSON)
 successor64:=base64.StdEncoding.EncodeToString(successor)
 genesisSetup:=func(old,transport string)(StandbyReceiverPins,error){
  var out StandbyReceiverPins
  c:=exec.CommandContext(ctx,"runuser","-u",genesisAccount,"--",bin,"standby-genesis-setup-preview","--old-pins",old,"--successor-key",successor64,"--transport-key",transport,"--confirm","create-dedicated-genesis-receiver")
  c.Dir="/var/lib/rovunet/genesis-home"
  b,e:=c.Output();if e!=nil{return out,e};e=json.Unmarshal(b,&out);return out,e
 }
 if _,e=genesisSetup(old64,transport64);e==nil{t.Fatal("old transport reused by genesis receiver")}
 nextPins,e:=genesisSetup(old64,newTransport64);if e!=nil{t.Fatal("independent genesis setup",e)}
 newACK:=nextPins.ACKPublicKey
 if nextPins.Recipient==p.Recipient||bytes.Equal(newACK,p.ACKPublicKey){t.Fatal("genesis identity not independent")}
 if again,x:=genesisSetup(old64,newTransport64);x!=nil||again.Recipient!=nextPins.Recipient||!bytes.Equal(again.ACKPublicKey,newACK){t.Fatal("genesis setup retry changed pins",x)}
 authorizeGenesis:=func(pin string)error{return exec.CommandContext(ctx,bin,"standby-genesis-authorize-preview","--transport-key",pin,"--confirm","install-dedicated-genesis-ssh-key").Run()}
 if e=authorizeGenesis(newTransport64);e!=nil{t.Fatal("genesis key install",e)}
 if e=authorizeGenesis(newTransport64);e!=nil{t.Fatal("genesis key exact retry",e)}
 if e=authorizeGenesis(transport64);e==nil{t.Fatal("genesis authorized key replaced")}
 if e=exec.CommandContext(ctx,"runuser","-u",genesisAccount,"--","/usr/bin/touch","/etc/ssh/rovunet-genesis-authorized_keys").Run();e==nil{t.Fatal("genesis receiver could modify SSH authorization")}
 pinOld:=func(n nodeFixture)error{return nodeLocal(n,"standby-node-pin-preview","--age-recipient",p.Recipient,"--ack-public-key",base64.StdEncoding.EncodeToString(p.ACKPublicKey),"--confirm","pin-without-promotion")}
 pinNext:=func(n nodeFixture)error{return nodeLocal(n,"standby-node-successor-pin-preview","--age-recipient",nextPins.Recipient,"--ack-public-key",base64.StdEncoding.EncodeToString(newACK),"--confirm","pin-certified-successor-replica")}
 nodePins:=map[string]any{}
 for i:=range nodes{
  n:=&nodes[i]
  output,x:=runTransport("--node",n.n.ID);if x!=nil{t.Fatal("node transport provisioning",x)}
  encoded:=strings.TrimSpace(string(output))
  n.next=standbyFixtureSSHKey(t,filepath.Join(candidate,"successor-node-"+n.n.ID+".key"))
  if base64.StdEncoding.EncodeToString(n.next.PublicKey().Marshal())!=encoded{t.Fatal("node public output mismatch")}
  if x=nodeLocal(*n,"standby-node-transport-authorize-preview","--node",n.n.ID,"--transport-key",encoded,"--candidate-key",successor64,"--confirm","install-dedicated-successor-node-key");x!=nil{t.Fatal("local node authorization",x)}
  nodePins[n.n.ID]=map[string]any{"address":fmt.Sprintf("127.0.0.1:%d",n.n.Port),"user":"root","host_key":n.host.Marshal(),"transport_key":n.next.PublicKey().Marshal()}
 }
 if multi{
  if e=pinOld(nodes[0]);e!=nil{t.Fatal("first independent node pin",e)}
  bad:=StandbySSHPeer{Address:fmt.Sprintf("127.0.0.1:%d",nodes[1].n.Port),User:"root",HostKey:nodes[1].host,Signer:nodes[0].next}
  if c,x:=bad.connect(ctx);x==nil{c.Close();t.Fatal("cross-node transport authenticated")}
  bad.Signer=nodes[1].next;bad.HostKey=nodes[0].host
  if c,x:=bad.connect(ctx);x==nil{c.Close();t.Fatal("cross-node host pin accepted")}
 }
 plan:=map[string]any{"version":1,"recipient":nextPins.Recipient,"ack_public_key":newACK,"replica":map[string]any{"address":"127.0.0.1:22222","user":genesisAccount,"host_key":host.Marshal(),"transport_key":newTransportSigner.PublicKey().Marshal()},"nodes":nodePins,"old_receiver":p}
 writePlan:=func(){t.Helper();b,x:=json.Marshal(plan);if x!=nil{t.Fatal(x)};if x=os.WriteFile(filepath.Join(candidate,"successor-custody.json"),b,0600);x!=nil{t.Fatal(x)}}
 writePlan()
 if _,e=runCandidate("prepare","fence-certified-handover");e==nil{t.Fatal("candidate accepted unfrozen receiver")}
 if _,e=os.Lstat(filepath.Join(candidate,"successor-custody.seal"));!os.IsNotExist(e){t.Fatal("unsealed receiver staged custody")}
 primary:=primaryFixtureDir(t,l)
 replica:=PrimaryReplica{Controller:key,Recipient:recipient,Standby:ed25519.PublicKey(p.ACKPublicKey),
  Deliver:func(c context.Context,seq uint64,prev,digest string,w []byte)([]byte,error){return SendStandbyCheckpoint(c,peer,controller,recipient,ed25519.PublicKey(p.ACKPublicKey),seq,prev,digest,w)},
  DeliverHandover:func(c context.Context,proposal []byte)([]byte,error){return SendStandbyHandover(c,peer,proposal)}}
 if e=replica.Init(primary);e!=nil{t.Fatal(e)}
 if e=replica.Commit(ctx,primary,l,l);e!=nil{t.Fatal(e)}
 if e=replica.Freeze(ctx,primary);e!=nil{t.Fatal(e)}
 if _,e=replica.Handover(ctx,primary,ed25519.PublicKey(successor));e!=nil{t.Fatal("actual dedicated terminal seal",e)}
 wrongPins:=p;wrongPins.ACKPublicKey=newACK;plan["old_receiver"]=wrongPins;writePlan()
 if _,e=runCandidate("prepare","fence-certified-handover");e==nil{t.Fatal("incorrect independent old ACK pin accepted")}
 plan["old_receiver"]=p;writePlan()
 if multi{
  if _,e=runCandidate("prepare","fence-certified-handover");e==nil{t.Fatal("partial fence permitted ceremony")}
  markerExists(nodes[0],NodeFenceName,true);markerExists(nodes[1],NodeFenceName,false)
  for _,name:=range []string{"successor-prepared.cert","standby-successor.required"}{if _,e=os.Lstat(filepath.Join(candidate,name));!os.IsNotExist(e){t.Fatal("partial fence published authority",name)}}
  if e=pinOld(nodes[1]);e!=nil{t.Fatal("second independent node pin",e)}
 }
 if _,e=runCandidate("prepare","fence-certified-handover");e!=nil{t.Fatal("root candidate local receiver bridge",e)}
 certPath:=filepath.Join(candidate,"successor-prepared.cert")
 cert,e:=os.ReadFile(certPath);if e!=nil{t.Fatal(e)}
 preparedPath:=filepath.Join(StandbyReceiverDirectory,"store",standbySuccessorPrepareName)
 saved,e:=os.ReadFile(preparedPath);if e!=nil{t.Fatal(e)}
 var prepared successorPreparation
 if !standbyCanonical(saved,&prepared)||!bytes.Equal(prepared.Certificate,cert){t.Fatal("candidate certificate was not issued by original receiver store")}
 if _,e=runCandidate("prepare","fence-certified-handover");e!=nil{t.Fatal("local bridge exact retry",e)}
 if again,x:=os.ReadFile(certPath);x!=nil||!bytes.Equal(again,cert){t.Fatal("retry changed certificate",x)}
 for _,name:=range []string{"age.key","ack.key","controller.pub","standby-successor.required","ledger.json"}{if _,e=os.Lstat(filepath.Join(candidate,name));!os.IsNotExist(e){t.Fatal("candidate copied receiver secrets or activated prematurely",name)}}
 if _,e=send(peer);e==nil{t.Fatal("sealed receiver accepted old checkpoint")}
 genesisPeer:=StandbySSHPeer{Address:peer.Address,User:genesisAccount,HostKey:host,Signer:newTransportSigner}
 wrongGenesisPeer:=genesisPeer;wrongGenesisPeer.Signer=signer
 if connection,x:=wrongGenesisPeer.connect(ctx);x==nil{connection.Close();t.Fatal("old SSH key authenticated to genesis receiver")}
 gc,e:=genesisPeer.connect(ctx);if e!=nil{t.Fatal(e)}
 gs,e:=gc.NewSession();if e!=nil{gc.Close();t.Fatal(e)}
 if output,x:=gs.CombinedOutput("printf FORBIDDEN_GENESIS_SHELL");x==nil||bytes.Contains(output,[]byte("FORBIDDEN_GENESIS_SHELL")){gs.Close();gc.Close();t.Fatal("genesis SSH capability allowed arbitrary command")}
 gs.Close();gc.Close()
 if _,e=runCandidate("bootstrap","activate-certified-successor");e==nil{t.Fatal("unbound genesis accepted")}
 if _,e=os.Lstat(filepath.Join(candidate,"standby-successor.required"));!os.IsNotExist(e){t.Fatal("unbound receiver exposed successor authority")}
 rawProof,e:=os.ReadFile(filepath.Join(candidate,"successor-handover.json"));if e!=nil{t.Fatal(e)}
 var proof HandoverProof
 if !standbyCanonical(rawProof,&proof){t.Fatal("invalid fixture handover proof")}
 bind:=func(b GenesisReceiverBinding)error{
  raw,e:=json.Marshal(b);if e!=nil{return e}
  c:=exec.CommandContext(ctx,"runuser","-u",genesisAccount,"--",bin,"standby-genesis-bind-preview","--confirm","bind-certified-successor")
  c.Dir="/var/lib/rovunet/genesis-home";c.Stdin=bytes.NewReader(raw);return c.Run()
 }
 tampered:=append([]byte(nil),cert...);tampered[len(tampered)-1]^=1
 if e=bind(GenesisReceiverBinding{Proof:proof,Certificate:tampered});e==nil{t.Fatal("tampered genesis certificate accepted")}
 binding:=GenesisReceiverBinding{Proof:proof,Certificate:cert}
 if e=bind(binding);e!=nil{t.Fatal("bind actual terminal certificate",e)}
 if e=bind(binding);e!=nil{t.Fatal("binding exact retry",e)}
 if multi{
  for _,n:=range nodes{markerExists(n,NodeFenceName,true);markerExists(n,NodeSuccessorPrepareName,true)}
  if e=pinNext(nodes[0]);e!=nil{t.Fatal("first successor replica pin",e)}
  if _,e=runCandidate("bootstrap","activate-certified-successor");e==nil{t.Fatal("partial activation permitted writer")}
  markerExists(nodes[0],NodeSuccessorActivationName,true);markerExists(nodes[1],NodeSuccessorActivationName,false)
  if _,e=os.Lstat(filepath.Join(candidate,"standby-successor.required"));!os.IsNotExist(e){t.Fatal("partial activation exposed writer")}
  if _,e=exec.CommandContext(ctx,bin,"nodes","--dir",candidate,"link","--account",id).Output();e==nil{t.Fatal("partial activation exposed subscription")}
  if e=pinNext(nodes[1]);e!=nil{t.Fatal("second successor replica pin",e)}
 }
 if _,e=runCandidate("bootstrap","activate-certified-successor");e!=nil{t.Fatal("actual candidate bootstrap through dedicated SSH",e)}
 if _,e=runCandidate("bootstrap","activate-certified-successor");e!=nil{t.Fatal("actual bootstrap retry",e)}
 if _,e=os.Lstat(filepath.Join(candidate,"standby-successor.required"));e!=nil{t.Fatal("certified successor profile missing",e)}
 for _,name:=range []string{"age.key","ack.key","controller.pub","manager.key","ledger.json"}{if _,e=os.Lstat(filepath.Join(candidate,name));!os.IsNotExist(e){t.Fatal("candidate copied old private identity or parallel state",name)}}
 storePath:=filepath.Join(SuccessorGenesisReceiverDirectory,"store",successorGenesisName)
 marker,e:=os.ReadFile(filepath.Join(SuccessorGenesisReceiverDirectory,genesisAcceptedName));if e!=nil{t.Fatal("ACK marker missing",e)}
 var genesisACK successorGenesisACK
 if !verifySuccessorCanonicalSigned(marker,ed25519.PublicKey(newACK),4096,&genesisACK){t.Fatal("invalid independent genesis ACK")}
 newRecipient,e:=age.ParseX25519Recipient(nextPins.Recipient);if e!=nil{t.Fatal(e)}
 if e=VerifySuccessorGenesisACK(marker,proof,controller,cert,newRecipient,ed25519.PublicKey(newACK),genesisACK.Digest);e!=nil{t.Fatal(e)}
 syncCandidate:=func(){
  t.Helper()
  err:=exec.CommandContext(ctx,bin,"nodes","--dir",candidate,"sync").Run()
  if multi{if err==nil{t.Fatal("unready isolated nodes falsely marked healthy")}}else if err!=nil{t.Fatal("actual successor sync",err)}
 }
 if multi{
  for _,n:=range nodes{
   markerExists(n,NodeSuccessorActivationName,true)
   // Real old capability must now reject a valid signed old readiness request.
   q:=ReadyRequest{Version:1,Kind:"readiness",Nonce:ID(),Issued:time.Now().Unix(),Controller:l.Controller,Node:n.n.ID}
   frame,x:=Sign(q,key);if x!=nil{t.Fatal(x)}
   peer:=StandbySSHPeer{Address:fmt.Sprintf("127.0.0.1:%d",n.n.Port),User:"root",HostKey:n.host,Signer:n.legacy}
   cl,x:=peer.connect(ctx);if x!=nil{t.Fatal("old SSH transport not exercised",x)}
   se,x:=cl.NewSession();if x!=nil{cl.Close();t.Fatal(x)}
   se.Stdin=bytes.NewReader(frame)
   out,x:=se.CombinedOutput(bin+" nodes agent");se.Close();cl.Close()
   if x==nil||!bytes.Contains(out,[]byte("node authority fenced")){t.Fatal("old authority not rejected by durable fence",x)}
  }
 }
 syncCandidate()
 link,e:=exec.CommandContext(ctx,bin,"nodes","--dir",candidate,"link","--account",id).Output()
 if e!=nil||!bytes.Contains(link,[]byte("/sub/"+l.Account(id).Token+".json")){t.Fatal("successor lost original subscription token",e)}
 raw,e=os.ReadFile(storePath);if e!=nil{t.Fatal(e)}
 var epochRecord successorEpochRecord
 if !standbyCanonical(raw,&epochRecord)||epochRecord.Version!=2||epochRecord.GenesisDigest!=genesisACK.Digest||!bytes.Equal(epochRecord.GenesisACK,marker){t.Fatal("first successor mutation not durably replicated")}
 if st,x:=status(genesisAccount,"standby-genesis-status-local");x!=nil||st.Sequence!=epochRecord.Sequence||st.CommitUnix<=0{t.Fatal("verified successor replica metadata",st,x)}
 if multi{
  seed,x:=os.ReadFile(filepath.Join(candidate,"successor.key"));if x!=nil||len(seed)!=ed25519.SeedSize{t.Fatal("candidate seed unavailable",x)}
  epoch,x:=NewSuccessorEpoch(proof,controller,cert,newRecipient,ed25519.PublicKey(newACK),genesisACK.Digest,marker);if x!=nil{t.Fatal(x)}
  journal:=SuccessorEpochJournal{Epoch:epoch,Signer:ed25519.NewKeyFromSeed(seed)}
  final,x:=journal.ReadOperational(filepath.Join(candidate,"successor-epoch"));if x!=nil||final.Sequence!=epochRecord.Sequence{t.Fatal("successor durable epoch not synchronized",x)}
  a,b:=final.Ledger.Account(id),l.Account(id)
  if a==nil||a.ID!=b.ID||a.Token!=b.Token||a.Period!=b.Period||a.Expires!=b.Expires||a.QuotaGB!=b.QuotaGB||a.Confirmed()!=b.Confirmed()||a.AvailableGB()!=6||len(a.Grants)!=2{t.Fatal("successor lost account or reserved quota")}
  for _,n:=range nodes{if got:=final.Ledger.Node(n.n.ID);got==nil||got.Health!="unavailable"{t.Fatal("unready node health not durably recorded")}}
  for _,g:=range a.Grants{if g.State!="pending"||g.Grant.GB!=2||b.Allocation(g.Grant.ID)==nil{t.Fatal("unready node released or replaced escrow")}}
  for _,platform:=range []string{"android","windows"}{
   feed,x:=final.Ledger.Feed(id,platform,time.Now());if x!=nil||!bytes.Contains(feed,[]byte(`"items":[]`)){t.Fatal("unready route exposed by successor",x)}
  }
  t.Log("actual two isolated SSH node fences, partial activation recovery, durable successor escrow and empty unhealthy feed verified")
 }
 if _,e=genesisSetup(old64,newTransport64);e!=nil{t.Fatal("used receiver setup retry",e)}
 if e=os.Rename(storePath,storePath+".held");e!=nil{t.Fatal(e)}
 if _,e=genesisSetup(old64,newTransport64);e==nil{t.Fatal("missing accepted highwater recreated")}
 if _,x:=status(genesisAccount,"standby-genesis-status-local");x==nil{t.Fatal("missing accepted highwater shown as verified")}
 if e=bind(binding);e==nil{t.Fatal("missing accepted highwater rebound")}
 if _,e=os.Lstat(storePath);!os.IsNotExist(e){t.Fatal("missing highwater unexpectedly restored")}
 if e=os.Rename(storePath+".held",storePath);e!=nil{t.Fatal(e)}
 if e=bind(binding);e!=nil{t.Fatal("restored exact highwater rejected",e)}
 sealPath:=filepath.Join(candidate,"successor-replica.key.seal")
 if e=os.Rename(sealPath,sealPath+".held");e!=nil{t.Fatal(e)}
 if e=exec.CommandContext(ctx,bin,"nodes","--dir",candidate,"sync").Run();e==nil{t.Fatal("missing transport seal allowed successor mutation")}
 if _,e=exec.CommandContext(ctx,bin,"nodes","--dir",candidate,"link","--account",id).Output();e==nil{t.Fatal("missing transport seal allowed successor read")}
 if _,e=runTransport("--replica");e==nil{t.Fatal("missing seal recreated after activation")}
 if e=os.Rename(sealPath+".held",sealPath);e!=nil{t.Fatal(e)}
 syncCandidate()
 if _,e=exec.CommandContext(ctx,bin,"nodes","--dir",candidate,"link","--account",id).Output();e!=nil{t.Fatal("restored exact transport seal rejected",e)}
 if multi{fixtureSuccessorLoopback(t,ctx,bin,candidate,l.Account(id),l.Controller)}
}

// Run the actual coordinator serve command twice on the isolated loopback.
// The roster is deliberately not native-ready: prove all four resource
// contracts and persisted identity across restart without inventing routes.
func fixtureSuccessorLoopback(t *testing.T,ctx context.Context,bin,dir string,account *Account,controller string){
 t.Helper()
 const listen="127.0.0.1:17895"
 transport:=&http.Transport{Proxy:nil,DisableKeepAlives:true};defer transport.CloseIdleConnections()
 client:=&http.Client{Transport:transport,Timeout:time.Second}
 get:=func(suffix string)([]byte,error){
  req,e:=http.NewRequestWithContext(ctx,http.MethodGet,"http://"+listen+"/sub/"+account.Token+suffix,nil);if e!=nil{return nil,e}
  r,e:=client.Do(req);if e!=nil{return nil,e};defer r.Body.Close()
  if r.StatusCode!=http.StatusOK||r.Header.Get("Cache-Control")!="no-store"||r.Header.Get("X-Content-Type-Options")!="nosniff"{return nil,errors.New("resource not ready")}
  raw,e:=io.ReadAll(io.LimitReader(r.Body,1<<20));if e!=nil{return nil,e};return raw,nil
 }
 run:=func(){
  t.Helper()
  procCtx,cancel:=context.WithCancel(ctx)
  defer cancel()
  proc:=exec.CommandContext(procCtx,bin,"nodes","--dir",dir,"serve","--listen",listen)
  proc.Stdout=io.Discard;proc.Stderr=io.Discard
  if e:=proc.Start();e!=nil{t.Fatal("start isolated coordinator",e)}
  done:=make(chan error,1);go func(){done<-proc.Wait()}()
  waited:=false
  defer func(){if !waited{cancel();<-done}}()
  deadline:=time.Now().Add(12*time.Second)
  for _,suffix:=range []string{".json",".windows.json",".status.json",".windows.status.json"}{
   for{
    raw,e:=get(suffix)
    if e==nil{
     if strings.Contains(suffix,"status"){
      var st Status
      if json.Unmarshal(raw,&st)!=nil||st.Server!=controller||st.Account!=account.ID||st.Period!=account.Period||st.Expires!=time.Unix(account.Expires,0).UTC().Format(time.RFC3339)||st.Limit!=account.QuotaGB*GiB||st.Used!=account.Confirmed()||st.State!="active"{t.Fatal("successor loopback changed account status")}
     }else{
      var feed struct{Version int `json:"version"`;Items []json.RawMessage `json:"items"`}
      if json.Unmarshal(raw,&feed)!=nil||feed.Version!=1||feed.Items==nil||len(feed.Items)!=0{t.Fatal("successor loopback published an unready route")}
     }
     break
    }
    if ctx.Err()!=nil||time.Now().After(deadline){t.Fatal("isolated successor resource not ready",suffix,e)}
    time.Sleep(100*time.Millisecond)
   }
  }
  if e:=proc.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal("stop isolated coordinator",e)}
  select{
  case e:=<-done:waited=true;if e!=nil{t.Fatal("coordinator graceful stop",e)}
  case <-time.After(8*time.Second):t.Fatal("coordinator did not stop gracefully")
  }
 }
 run();run()
 t.Log("actual successor serve/restart verified four original-token loopback resources")
}

