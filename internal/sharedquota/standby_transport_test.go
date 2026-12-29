//go:build linux

package sharedquota

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
)

type standbyTransportFixture struct {
	controller,standby,other ed25519.PublicKey
	key ed25519.PrivateKey
	identity *age.X25519Identity
	ledger *Ledger
	account,node,dir string
}

func makeStandbyTransportFixture(t *testing.T,dir string,transportPins ...ssh.PublicKey) standbyTransportFixture {
	t.Helper()
	pub,key,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil {t.Fatal(err)}
	other,_,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil {t.Fatal(err)}
	var transport ssh.PublicKey
	if len(transportPins)==1 {
		transport=transportPins[0]
	} else if len(transportPins)==0 {
		transportPub,_,e:=ed25519.GenerateKey(rand.Reader)
		if e!=nil {t.Fatal(e)}
		transport,e=ssh.NewPublicKey(transportPub)
		if e!=nil {t.Fatal(e)}
	} else {t.Fatal("expected at most one fixture transport pin")}
	if err=os.MkdirAll(dir,0700);err!=nil {t.Fatal(err)}
	if err=os.Chmod(dir,0700);err!=nil {t.Fatal(err)}
	pins,err:=ProvisionStandbyReceiver(dir,pub,transport)
	if err!=nil {t.Fatal(err)}
	identityRaw,err:=os.ReadFile(filepath.Join(dir,"age.key"))
	if err!=nil {t.Fatal(err)}
	identity,err:=age.ParseX25519Identity(strings.TrimSpace(string(identityRaw)))
	if err!=nil||identity.Recipient().String()!=pins.Recipient {t.Fatal("fixture recipient pin mismatch",err)}
	standby:=ed25519.PublicKey(pins.ACKPublicKey)
	l:=&Ledger{Version:1,Controller:BindingID(pub)}
	n:=Node{ID:ID(),Host:"192.0.2.1",Port:22,SSHKey:"/fixture/key",KnownHosts:"/fixture/known_hosts",PublicKey:other}
	if err=l.AddNode(n);err!=nil {t.Fatal(err)}
	id,err:=l.Create("fixture-account",10,time.Now().Add(time.Hour))
	if err!=nil {t.Fatal(err)}
	if _,err=l.Allocate(id,n.ID,7,time.Now());err!=nil {t.Fatal(err)}
	return standbyTransportFixture{controller:pub,standby:standby,other:other,key:key,identity:identity,ledger:l,account:id,node:n.ID,dir:dir}
}

func standbyFixtureWire(t *testing.T,f standbyTransportFixture,seq uint64,prev string)([]byte,string,[]byte) {
	t.Helper()
	w,d,err:=SealStandbyCheckpoint(f.ledger,f.key,f.identity.Recipient(),seq,prev)
	if err!=nil {t.Fatal(err)}
	header,err:=standbyHeader(seq,prev,len(w))
	if err!=nil {t.Fatal(err)}
	return w,d,append(header,w...)
}

type fixtureLostStandbyACK struct{}
func (fixtureLostStandbyACK) Write([]byte)(int,error){return 0,errors.New("fixture ACK connection lost")}

func TestStandbyReceiverFraming(t *testing.T) {
	f:=makeStandbyTransportFixture(t,filepath.Join(t.TempDir(),"receiver"))
	_,d,frame:=standbyFixtureWire(t,f,1,"")
	invalid:=[][]byte{frame[:7],frame[:len(frame)-1],append(append([]byte(nil),frame...),1)}
	oversize:=append([]byte(nil),frame...)
	binary.BigEndian.PutUint32(oversize[80:84],uint32(maxStandbyWire+1))
	invalid=append(invalid,oversize)
	badPrevious:=append([]byte(nil),frame...)
	badPrevious[16]=1
	invalid=append(invalid,badPrevious)
	for _,bad:=range invalid {
		var out bytes.Buffer
		if err:=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(bad),&out);err==nil || out.Len()!=0 {
			t.Fatal("invalid receiver request acknowledged")
		}
	}
	store:=filepath.Join(f.dir,"store")
	if _,_,err:=ReadStandbyStore(store,f.controller,f.identity,f.standby);err==nil {t.Fatal("invalid request committed")}
	// Commit even when the response is lost, then recover by exact retry.
	if err:=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(frame),fixtureLostStandbyACK{});err==nil {t.Fatal("lost ACK reported success")}
	if p,_,e:=ReadStandbyStore(store,f.controller,f.identity,f.standby);e!=nil || p.Digest!=d {t.Fatal("lost ACK lost durable checkpoint",e)}
	var out bytes.Buffer
	if err:=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(frame),&out);err!=nil {t.Fatal(err)}
	if err:=VerifyStandbyACK(out.Bytes(),f.controller,f.identity.Recipient(),f.standby,1,"",d);err!=nil {t.Fatal(err)}
	cp,_,err:=ReadStandbyStore(store,f.controller,f.identity,f.standby)
	if err!=nil || cp.Ledger.Account(f.account).AvailableGB()!=3 {t.Fatal("receiver lost escrow",err)}
	// Never regenerate a missing key or accept unsafe key storage.
	if err=os.Chmod(filepath.Join(f.dir,"ack.key"),0644);err!=nil {t.Fatal(err)}
	out.Reset()
	if err=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(frame),&out);err==nil || out.Len()!=0 {t.Fatal("public ACK identity accepted")}
	if err=os.Remove(filepath.Join(f.dir,"ack.key"));err!=nil {t.Fatal(err)}
	if err=ReceiveStandbyFromDirectory(f.dir,bytes.NewReader(frame),&out);err==nil {t.Fatal("missing ACK identity accepted")}
	if _,err=os.Stat(filepath.Join(f.dir,"ack.key"));!os.IsNotExist(err){t.Fatal("missing identity was regenerated")}
}

func standbyFixtureSSHKey(t *testing.T,path string) ssh.Signer {
	t.Helper()
	b,err:=os.ReadFile(path)
	if err!=nil {t.Fatal(err)}
	s,err:=ssh.ParsePrivateKey(b)
	if err!=nil {t.Fatal(err)}
	return s
}

func TestStandbyRestrictedOpenSSHFixture(t *testing.T) {
	if os.Getenv("ROVUNET_ISOLATED_STANDBY_SSH")!="1" {t.Skip("requires dedicated mount/network namespace fixture")}
	if os.Geteuid()!=0 {t.Fatal("requires isolated root fixture")}
	for _,ns:=range []string{"mnt","net"} {
		own,e:=os.Readlink("/proc/self/ns/"+ns)
		init,e2:=os.Readlink("/proc/1/ns/"+ns)
		if e!=nil || e2!=nil || own==init {t.Fatal("fixture is not isolated")}
	}
	t.Setenv("TMPDIR","/root") // All primary fixture state is on the isolated tmpfs.
	signer:=standbyFixtureSSHKey(t,"/root/standby-transport")
	f:=makeStandbyTransportFixture(t,StandbyReceiverDirectory,signer.PublicKey())
	host:=standbyFixtureSSHKey(t,"/root/standby-host").PublicKey()
	wrongHost:=standbyFixtureSSHKey(t,"/root/standby-wrong-host").PublicKey()
	wrongSigner:=standbyFixtureSSHKey(t,"/root/standby-wrong-key")
	line,err:=StandbyAuthorizedKeyLine(signer.PublicKey())
	if err!=nil {t.Fatal(err)}
	if err=os.WriteFile("/root/.ssh/authorized_keys",[]byte(line),0600);err!=nil {t.Fatal(err)}
	peer:=StandbySSHPeer{Address:"127.0.0.1:22222",User:"root",HostKey:host,Signer:signer}
	ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second)
	defer cancel()
	send:=func(p StandbySSHPeer,standby ed25519.PublicKey,seq uint64,prev,digest string,wire []byte)([]byte,error) {
		return SendStandbyCheckpoint(ctx,p,f.controller,f.identity.Recipient(),standby,seq,prev,digest,wire)
	}
	wire,d1,_:=standbyFixtureWire(t,f,1,"")
	bad:=peer;bad.HostKey=wrongHost
	if _,err=send(bad,f.standby,1,"",d1,wire);err==nil {t.Fatal("wrong SSH host pin accepted")}
	bad=peer;bad.Signer=wrongSigner
	if _,err=send(bad,f.standby,1,"",d1,wire);err==nil {t.Fatal("wrong SSH transport key accepted")}
	primary:=primaryFixtureDir(t,f.ledger)
	p:=PrimaryReplica{Controller:f.key,Recipient:f.identity.Recipient(),Standby:f.standby,
		Deliver:func(c context.Context,seq uint64,prev,digest string,w []byte)([]byte,error){return SendStandbyCheckpoint(c,peer,f.controller,f.identity.Recipient(),f.standby,seq,prev,digest,w)}}
	if err=p.Init(primary);err!=nil {t.Fatal(err)}
	if err=p.Commit(ctx,primary,f.ledger,f.ledger);err!=nil {t.Fatal(err)}
	ack,err:=send(peer,f.standby,1,"",d1,wire)
	if err!=nil {t.Fatal(err)}
	if err=VerifyStandbyACK(ack,f.controller,f.identity.Recipient(),f.standby,1,"",d1);err!=nil {t.Fatal(err)}
	if _,err=send(peer,f.other,1,"",d1,wire);err==nil {t.Fatal("wrong ACK public key accepted")}
	if _,err=send(peer,f.standby,1,"",strings.Repeat("a",64),wire);err==nil {t.Fatal("wrong expected ACK digest accepted")}
	retry,_,_:=standbyFixtureWire(t,f,1,"")
	if a,e:=send(peer,f.standby,1,"",d1,retry);e!=nil || !bytes.Equal(ack,a) {t.Fatal("exact SSH retry failed",e)}
	if err=f.ledger.RecordHealth(f.node,true,time.Now());err!=nil {t.Fatal(err)}
	wire2,d2,_:=standbyFixtureWire(t,f,2,d1)
	before:=primaryFixtureLedger(t,primary)
	deliver:=p.Deliver
	p.Deliver=func(c context.Context,seq uint64,prev,digest string,w []byte)([]byte,error){
		if _,e:=deliver(c,seq,prev,digest,w);e!=nil {return nil,e}
		return nil,errors.New("fixture SSH ACK lost before primary commit")
	}
	if err=p.Commit(ctx,primary,before,f.ledger);err==nil {t.Fatal("lost SSH ACK reported primary success")}
	if l:=primaryFixtureLedger(t,primary);l.Node(f.node).Health!="" {t.Fatal("primary changed before ACK")}
	p.Deliver=deliver
	if err=p.Recover(ctx,primary);err!=nil {t.Fatal(err)}
	if l:=primaryFixtureLedger(t,primary);l.Node(f.node).Health!="ready" || l.Account(f.account).AvailableGB()!=3 {t.Fatal("real SSH primary recovery lost ledger state")}
	if _,err=send(peer,f.standby,2,d1,d2,wire2);err!=nil {t.Fatal(err)}
	if _,err=send(peer,f.standby,1,"",d1,wire);err==nil {t.Fatal("old checkpoint replay accepted")}
	fork,dFork,_:=standbyFixtureWire(t,f,2,strings.Repeat("a",64))
	if _,err=send(peer,f.standby,2,strings.Repeat("a",64),dFork,fork);err==nil {t.Fatal("fork accepted")}
	cp,_,err:=ReadStandbyStore(filepath.Join(f.dir,"store"),f.controller,f.identity,f.standby)
	if err!=nil || cp.Sequence!=2 || cp.Digest!=d2 || cp.Ledger.Account(f.account).AvailableGB()!=3 {t.Fatal("SSH receiver state mismatch",err)}
	client,err:=peer.connect(ctx)
	if err!=nil {t.Fatal(err)}
	defer client.Close()
	s,err:=client.NewSession()
	if err!=nil {t.Fatal(err)}
	if output,e:=s.CombinedOutput("printf FORBIDDEN_SHELL");e==nil || bytes.Contains(output,[]byte("FORBIDDEN_SHELL")){s.Close();t.Fatal("restricted key ran an arbitrary command")}
	s.Close()
	s,err=client.NewSession()
	if err!=nil {t.Fatal(err)}
	if e:=s.RequestPty("xterm",24,80,ssh.TerminalModes{});e==nil {s.Close();t.Fatal("restricted key allocated PTY")}
	s.Close()
	conn,e:=client.Dial("tcp","127.0.0.1:22222")
	if e==nil {conn.Close();t.Fatal("restricted key permitted forwarding")}
}
