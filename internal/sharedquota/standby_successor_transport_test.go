//go:build linux

package sharedquota

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "encoding/binary"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "filippo.io/age"
)

func provisionGenesisFixture(t *testing.T,dir string,proof HandoverProof,old ed25519.PublicKey,cert []byte,identity *age.X25519Identity,key ed25519.PrivateKey){
 t.Helper()
 if e:=os.MkdirAll(dir,0700);e!=nil{t.Fatal(e)}
 if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 raw,e:=SuccessorGenesisHandoverJSON(proof,old);if e!=nil{t.Fatal(e)}
 for name,data:=range map[string][]byte{"old-controller.pub":old,"handover.json":raw,"successor.cert":cert,"age.key":[]byte(identity.String()+"\n"),"ack.key":key.Seed()}{
  if e=os.WriteFile(filepath.Join(dir,name),data,0600);e!=nil{t.Fatal(e)}
 }
 if e=os.Mkdir(filepath.Join(dir,"store"),0700);e!=nil{t.Fatal(e)}
}

// Called with the actual signed terminal handover and all-node preparation
// evidence from the two-node fixture, not a bypassed certificate.
func exerciseSuccessorGenesisTransport(t *testing.T,l *Ledger,proof HandoverProof,old ed25519.PublicKey,cert []byte,evidence map[string]NodePreparedEvidence,successor ed25519.PrivateKey,identity *age.X25519Identity,ackKey ed25519.PrivateKey,now time.Time,makeDir func()string){
 t.Helper()
 ack:=ackKey.Public().(ed25519.PublicKey)
 outbox,bootstrap:=makeDir(),makeDir()
 wire,digest,e:=PrepareSuccessorGenesisOutbox(outbox,l,proof,old,cert,evidence,successor,identity.Recipient(),ack,now);if e!=nil{t.Fatal(e)}
 if again,d,e:=PrepareSuccessorGenesisOutbox(outbox,l,proof,old,cert,nil,successor,identity.Recipient(),ack,now.Add(10*time.Minute));e!=nil||d!=digest||!bytes.Equal(again,wire){t.Fatal("outbox retry rebuilt or lost exact wire",e)}
 if _,_,e=PrepareSuccessorGenesisOutbox(makeDir(),l,proof,old,cert,evidence,successor,identity.Recipient(),ack,now.Add(10*time.Minute));e==nil{t.Fatal("fresh stale outbox accepted")}
 wrongIdentity,e:=age.GenerateX25519Identity();if e!=nil{t.Fatal(e)}
 if _,_,e=PrepareSuccessorGenesisOutbox(outbox,l,proof,old,cert,evidence,successor,wrongIdentity.Recipient(),ack,now);e==nil{t.Fatal("outbox switched recipient")}
 if _,_,e=PrepareSuccessorGenesisOutbox(bootstrap,l,proof,old,cert,nil,successor,identity.Recipient(),ack,now);e==nil{t.Fatal("new outbox without node preparations")}
 dir:=filepath.Join(t.TempDir(),"genesis-receiver")
 provisionGenesisFixture(t,dir,proof,old,cert,identity,ackKey)
 h,e:=successorGenesisHeader(len(wire));if e!=nil{t.Fatal(e)}
 frame:=append(h,wire...)
 badLen:=append([]byte(nil),frame...)
 binary.BigEndian.PutUint32(badLen[8:12],uint32(maxStandbyWire+1))
 for _,bad:=range [][]byte{frame[:7],frame[:len(frame)-1],append(append([]byte(nil),frame...),1),badLen}{
  var out bytes.Buffer
  if e=ReceiveSuccessorGenesisFromDirectory(dir,bytes.NewReader(bad),&out);e==nil||out.Len()!=0{t.Fatal("bad genesis frame returned ACK")}
 }
 certPath:=filepath.Join(dir,"successor.cert")
 if e=os.Chmod(certPath,0644);e!=nil{t.Fatal(e)}
 var out bytes.Buffer
 if e=ReceiveSuccessorGenesisFromDirectory(dir,bytes.NewReader(frame),&out);e==nil||out.Len()!=0{t.Fatal("unsafe local certificate accepted")}
 if e=os.Chmod(certPath,0600);e!=nil{t.Fatal(e)}
 badCert:=append([]byte(nil),cert...);badCert[len(badCert)-1]^=1
 if e=os.WriteFile(certPath,badCert,0600);e!=nil{t.Fatal(e)}
 if e=ReceiveSuccessorGenesisFromDirectory(dir,bytes.NewReader(frame),&out);e==nil||out.Len()!=0{t.Fatal("wire supplied missing local trust")}
 if e=os.WriteFile(certPath,cert,0600);e!=nil{t.Fatal(e)}
 if _,e=os.Stat(filepath.Join(dir,"store",successorGenesisName));!os.IsNotExist(e){t.Fatal("rejected frame wrote receiver state",e)}
 if e=ReceiveSuccessorGenesisFromDirectory(dir,bytes.NewReader(frame),fixtureLostStandbyACK{});e==nil{t.Fatal("lost response reported success")}
 if e=ReceiveSuccessorGenesisFromDirectory(dir,bytes.NewReader(frame),&out);e!=nil{t.Fatal(e)}
 if e=VerifySuccessorGenesisACK(out.Bytes(),proof,old,cert,identity.Recipient(),ack,digest);e!=nil{t.Fatal(e)}
 exerciseSuccessorEpochJournal(t,l,proof,old,cert,successor,identity,ackKey,wire,digest,out.Bytes(),filepath.Join(dir,"store"),nil,now,makeDir)
 if e=os.Remove(certPath);e!=nil{t.Fatal(e)}
 if e=ReceiveSuccessorGenesisFromDirectory(dir,bytes.NewReader(frame),&bytes.Buffer{});e==nil{t.Fatal("missing local pin regenerated")}

 if os.Getenv("ROVUNET_ISOLATED_STANDBY_SSH")=="1"{
  if os.Geteuid()!=0{t.Fatal("requires isolated root fixture")}
  for _,ns:=range []string{"mnt","net"}{
   own,x:=os.Readlink("/proc/self/ns/"+ns);init,y:=os.Readlink("/proc/1/ns/"+ns)
   if x!=nil||y!=nil||own==init{t.Fatal("fixture is not isolated")}
  }
  provisionGenesisFixture(t,SuccessorGenesisReceiverDirectory,proof,old,cert,identity,ackKey)
  // Two independently installed SSH keys, with mutually exclusive commands.
  oldKey:=standbyFixtureSSHKey(t,"/root/standby-transport")
  newKey:=standbyFixtureSSHKey(t,"/root/standby-wrong-key")
  host:=standbyFixtureSSHKey(t,"/root/standby-host").PublicKey()
  wrongHost:=standbyFixtureSSHKey(t,"/root/standby-wrong-host").PublicKey()
  oldLine,e:=StandbyAuthorizedKeyLine(oldKey.PublicKey());if e!=nil{t.Fatal(e)}
  newLine,e:=SuccessorGenesisAuthorizedKeyLine(newKey.PublicKey());if e!=nil{t.Fatal(e)}
  if e=os.WriteFile("/root/.ssh/authorized_keys",[]byte(oldLine+newLine),0600);e!=nil{t.Fatal(e)}
  peer:=StandbySSHPeer{Address:"127.0.0.1:22222",User:"root",HostKey:host,Signer:newKey}
  ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
  wrong:=peer;wrong.HostKey=wrongHost
  if _,e=ReplicateSuccessorGenesis(ctx,wrong,outbox,bootstrap,l,proof,old,cert,evidence,successor,identity.Recipient(),ack,now);e==nil{t.Fatal("wrong SSH host pin accepted")}
  wrong=peer;wrong.Signer=oldKey
  if _,e=SendSuccessorGenesis(ctx,wrong,proof,old,cert,identity.Recipient(),ack,digest,wire);e==nil{t.Fatal("epoch-zero SSH capability accepted successor genesis")}
  client,e:=peer.connect(ctx);if e!=nil{t.Fatal(e)}
  for _,command:=range []string{StandbyReceiveCommand,"printf FORBIDDEN_SHELL"}{
   ses,e:=client.NewSession();if e!=nil{t.Fatal(e)}
   ses.Stdin=bytes.NewReader(frame)
   if reply,x:=ses.CombinedOutput(command);x==nil||bytes.Contains(reply,[]byte("FORBIDDEN_SHELL")){ses.Close();client.Close();t.Fatal("successor SSH capability ran unrelated command")}
   ses.Close()
  }
  ses,e:=client.NewSession();if e!=nil{t.Fatal(e)}
  ses.Stdin=bytes.NewReader(append(append([]byte(nil),frame...),1))
  if e=ses.Run(SuccessorGenesisReceiveCommand);e==nil{t.Fatal("actual SSH accepted trailing frame")}
  ses.Close();client.Close()
  if _,e=os.Stat(filepath.Join(SuccessorGenesisReceiverDirectory,"store",successorGenesisName));!os.IsNotExist(e){t.Fatal("failed actual SSH attempt wrote state",e)}
  // Deliberately discard the first verified remote ACK before local recording.
  receipt,e:=SendSuccessorGenesis(ctx,peer,proof,old,cert,identity.Recipient(),ack,digest,wire);if e!=nil{t.Fatal(e)}
  if e=VerifySuccessorBootstrapACK(bootstrap,l,proof,old,cert,identity.Recipient(),ack,digest);e==nil{t.Fatal("remote ACK alone created local bootstrap")}
  if _,e=SendSuccessorGenesis(ctx,peer,proof,old,cert,identity.Recipient(),ack,strings.Repeat("a",64),wire);e==nil{t.Fatal("wrong expected genesis digest succeeded")}
  if d,e:=ReplicateSuccessorGenesis(ctx,peer,outbox,bootstrap,l,proof,old,cert,nil,successor,identity.Recipient(),ack,now.Add(10*time.Minute));e!=nil||d!=digest{t.Fatal("actual SSH outbox reconciliation failed",e)}
  if e=VerifySuccessorBootstrapACK(bootstrap,l,proof,old,cert,identity.Recipient(),ack,digest);e!=nil{t.Fatal(e)}
  cp,remoteACK,e:=ReadSuccessorGenesis(filepath.Join(SuccessorGenesisReceiverDirectory,"store"),proof,old,cert,identity,ack)
  if e!=nil||cp.Digest!=digest||!bytes.Equal(receipt,remoteACK)||cp.Ledger.Controller!=l.Controller{t.Fatal("actual SSH replica mismatch",e)}
  if d,e:=ReplicateSuccessorGenesis(ctx,StandbySSHPeer{},outbox,bootstrap,l,proof,old,cert,nil,successor,identity.Recipient(),ack,now.Add(10*time.Minute));e!=nil||d!=digest{t.Fatal("verified completed bootstrap required network",e)}
  exerciseSuccessorEpochJournal(t,l,proof,old,cert,successor,identity,ackKey,wire,digest,receipt,filepath.Join(SuccessorGenesisReceiverDirectory,"store"),&peer,now,makeDir)
 }
 path:=filepath.Join(outbox,successorOutboxName)
 if e=os.WriteFile(path,[]byte("corrupt"),0600);e!=nil{t.Fatal(e)}
 if _,_,e=PrepareSuccessorGenesisOutbox(outbox,l,proof,old,cert,evidence,successor,identity.Recipient(),ack,now);e==nil{t.Fatal("corrupt outbox replaced")}
 if got,e:=os.ReadFile(path);e!=nil||string(got)!="corrupt"{t.Fatal("corrupt outbox mutated",e)}
}
