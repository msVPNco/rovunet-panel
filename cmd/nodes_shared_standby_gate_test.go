//go:build linux

package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"encoding/json"
	"net"
	"strconv"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/msVPNco/rovunet-panel/internal/quota"
	"github.com/msVPNco/rovunet-panel/internal/sharedquota"
	"golang.org/x/crypto/ssh"
)

func TestSharedQuotaStandbyPartialMarkerFailsClosed(t *testing.T){
	dir:=filepath.Join(t.TempDir(),"manager")
	if e:=secureDirectory(dir);e!=nil{t.Fatal(e)}
	key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
	l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(key.Public().(ed25519.PublicKey))}
	if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
	if e=managerEdit(dir,func(l *sharedquota.Ledger)error{_,e:=l.Create("fixture",10,time.Now().Add(time.Hour));return e});e!=nil{t.Fatal(e)}
	raw,e:=os.ReadFile(filepath.Join(dir,"ledger.json"));if e!=nil{t.Fatal(e)}
	if controller,x:=coordinatorServiceController(dir);x!=nil||controller!=l.Controller{t.Fatal("standalone service authority rejected",x)}
	// Each marker independently prevents fallback, even if malformed.
	for _,name:=range []string{managerStandbySetupName,managerStandbySetupReadyName,managerStandbyProfileName,sharedquota.PrimaryStandbyDirectoryName,managerStandbyTransportKey,sharedquota.PrimaryStandbyFreezeName,sharedquota.PrimaryStandbyHandoverProposalName,sharedquota.PrimaryStandbyHandoverReceiptName,managerSuccessorProfileName,managerSuccessorKey,managerSuccessorTransportKey,managerSuccessorTransportKey+candidatePeerSealSuffix,managerSuccessorJournalName,candidateCustodyName,candidateSealName,candidateCertName,candidateProofName,candidateOutboxName,candidateBootstrapName,managerSuccessorNodePrefix+"partial.key"}{
		path:=filepath.Join(dir,name)
		if e=os.WriteFile(path,[]byte("partial"),0600);e!=nil{t.Fatal(e)}
		if _,_,e=loadManager(dir);e==nil{t.Fatal("partial HA state readable")}
		if _,e=coordinatorServiceController(dir);e==nil{t.Fatal("partial HA accepted for service installation")}
		if e=managerEdit(dir,func(*sharedquota.Ledger)error{t.Fatal("mutation ran without standby");return nil});e==nil{t.Fatal("partial HA state mutated")}
		if e=saveManager(dir,l);e==nil{t.Fatal("direct save bypassed partial HA marker")}
		if e=reconcile(context.Background(),dir,func(context.Context,sharedquota.Node,[]byte)([]byte,error){t.Fatal("partial HA sent remote request");return nil,nil});e==nil{t.Fatal("partial HA reconciled")}
		if e=requireNoManagerStandby(dir);e==nil{t.Fatal("unsupported side effect accepted while standby staged")}
		got,e:=os.ReadFile(filepath.Join(dir,"ledger.json"));if e!=nil||!bytes.Equal(got,raw){t.Fatal("marker failure changed ledger",e)}
		if e=os.Remove(path);e!=nil{t.Fatal(e)}
	}
}

func TestSharedQuotaStandbyCoordinatorGateOpenSSH(t *testing.T){
	if os.Getenv("ROVUNET_ISOLATED_STANDBY_SSH")!="1"{t.Skip("requires isolated OpenSSH fixture")}
	if os.Geteuid()!=0{t.Fatal("requires isolated root fixture")}
	for _,ns:=range []string{"mnt","net"}{
		own,e:=os.Readlink("/proc/self/ns/"+ns);init,e2:=os.Readlink("/proc/1/ns/"+ns)
		if e!=nil||e2!=nil||own==init{t.Fatal("fixture is not isolated")}
	}
	t.Setenv("TMPDIR","/root")
	root:=t.TempDir();dir:=filepath.Join(root,"manager")
	if e:=secureDirectory(dir);e!=nil{t.Fatal(e)}
	key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
	pub:=key.Public().(ed25519.PublicKey)
	l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(pub)}
	np,nk,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
	node:=sharedquota.Node{ID:sharedquota.ID(),Host:"node.invalid",Port:22,SSHKey:"/fixture/node",KnownHosts:"/fixture/hosts",PublicKey:np}
	if e=l.AddNode(node);e!=nil{t.Fatal(e)}
	id,e:=l.Create("fixture-account",10,time.Now().Add(time.Hour));if e!=nil{t.Fatal(e)}
	token,period:=l.Account(id).Token,l.Account(id).Period
	if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
	replica:=sharedquota.StandbyReceiverDirectory
	if e=os.MkdirAll(filepath.Join(replica,"store"),0700);e!=nil{t.Fatal(e)}
	identity,e:=age.GenerateX25519Identity();if e!=nil{t.Fatal(e)}
	ackPub,ackKey,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
	for name,raw:=range map[string][]byte{"controller.pub":pub,"age.key":[]byte(identity.String()+"\n"),"ack.key":ackKey.Seed()}{
		if e=privateCreate(filepath.Join(replica,name),raw);e!=nil{t.Fatal(e)}
	}
	if e=sharedquota.InitStandbyStore(filepath.Join(replica,"store"),pub,identity,ackPub);e!=nil{t.Fatal(e)}
	transportRaw,e:=os.ReadFile("/root/standby-transport");if e!=nil{t.Fatal(e)}
	signer,e:=ssh.ParsePrivateKey(transportRaw);if e!=nil{t.Fatal(e)}
	hostRaw,e:=os.ReadFile("/root/standby-host.pub");if e!=nil{t.Fatal(e)}
	hostKey,_,_,_,e:=ssh.ParseAuthorizedKey(hostRaw);if e!=nil{t.Fatal(e)}
	line,e:=sharedquota.StandbyAuthorizedKeyLine(signer.PublicKey());if e!=nil{t.Fatal(e)}
	auth:=func(on bool){t.Helper();var raw []byte;if on{raw=[]byte(line)};if e:=os.WriteFile("/root/.ssh/authorized_keys",raw,0600);e!=nil{t.Fatal(e)}}
	auth(true)
	profile:=managerStandbyProfile{Version:1,Purpose:managerStandbyPurpose,Controller:l.Controller,Recipient:identity.Recipient().String(),Standby:ackPub,
		Address:"127.0.0.1:22222",User:"root",HostKey:hostKey.Marshal(),TransportKey:signer.PublicKey().Marshal()}
	ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
	badSetup:=profile;badSetup.TransportKey=hostKey.Marshal()
	if e=activatePrimaryStandby(ctx,dir,badSetup,transportRaw);e==nil{t.Fatal("wrong transport pin accepted")}
	if on,x:=managerStandbyPresence(dir);x!=nil||on{t.Fatal("invalid input staged authority",x)}
	if v:=menuManagerStandbyStatus(dir);v.Role!="standalone"||!v.SetupAllowed{t.Fatal("standalone menu status",v)}
	auth(false)
	if e=activatePrimaryStandby(ctx,dir,profile,transportRaw);e==nil{t.Fatal("setup returned success without receiver ACK")}
	if _,_,e=loadManager(dir);e==nil{t.Fatal("sequence zero exposed subscription")}
	if _,e=coordinatorServiceController(dir);e==nil{t.Fatal("unacknowledged primary may not install persistent service")}
	if v:=menuManagerStandbyStatus(dir);v.Role!="primary-pending"||!v.SetupAllowed||v.Sequence!=0{t.Fatal("pending menu status",v)}
	if e=managerEdit(dir,func(*sharedquota.Ledger)error{t.Fatal("mutation ran before first ACK");return nil});e==nil{t.Fatal("unacknowledged setup allowed mutation")}
	badSetup=profile;badSetup.Address="127.0.0.1:22223"
	if e=activatePrimaryStandby(ctx,dir,badSetup,transportRaw);e==nil{t.Fatal("staged profile changed")}
	auth(true)
	if e=activatePrimaryStandby(ctx,dir,profile,transportRaw);e!=nil{t.Fatal("initial ACK recovery",e)}
	p,e:=loadManagerReplica(dir,key);if e!=nil||p==nil{t.Fatal("profile rejected",e)}
	initial,e:=p.Position(dir);if e!=nil||initial.Sequence!=1{t.Fatal("first checkpoint not committed",e)}
	if v:=menuManagerStandbyStatus(dir);v.Role!="primary"||v.SetupAllowed||v.Sequence!=initial.Sequence||v.CommitTime==""{t.Fatal("verified primary menu status",v)}
	if controller,x:=coordinatorServiceController(dir);x!=nil||controller!=l.Controller{t.Fatal("acknowledged primary service authority rejected",x)}
	inputPath:=filepath.Join(root,"primary-profile.json")
	keyPath:=filepath.Join(root,"primary-transport.key")
	input,e:=json.Marshal(profile);if e!=nil{t.Fatal(e)}
	if e=privateCreate(inputPath,input);e!=nil{t.Fatal(e)}
	if e=privateCreate(keyPath,transportRaw);e!=nil{t.Fatal(e)}
	command:=newPrimaryStandbySetupCommand(&dir)
	command.SetArgs([]string{"--profile-file",inputPath,"--ssh-key-file",keyPath})
	if e=command.ExecuteContext(ctx);e==nil{t.Fatal("setup CLI accepted missing confirmation")}
	command=newPrimaryStandbySetupCommand(&dir)
	command.SetArgs([]string{"--profile-file",inputPath,"--ssh-key-file",keyPath,"--confirm","enable-ack-required-primary"})
	if e=command.ExecuteContext(ctx);e!=nil{t.Fatal("setup CLI retry",e)}
	if retry,x:=p.Position(dir);x!=nil||retry.Sequence!=initial.Sequence||retry.Digest!=initial.Digest{t.Fatal("setup retry changed checkpoint",x)}
	// Loss after possible network send cannot create a fresh sequence-zero head.
	headPath:=filepath.Join(dir,sharedquota.PrimaryStandbyDirectoryName,"head.json")
	heldPath:=headPath+".fixture-held"
	if e=os.Rename(headPath,heldPath);e!=nil{t.Fatal(e)}
	if e=activatePrimaryStandby(ctx,dir,profile,transportRaw);e==nil{t.Fatal("missing committed head recreated")}
	if _,e=os.Lstat(headPath);!os.IsNotExist(e){t.Fatal("missing head was replaced")}
	if e=os.Rename(heldPath,headPath);e!=nil{t.Fatal(e)}
	remote:=func()*sharedquota.Ledger{
		t.Helper();cp,_,err:=sharedquota.ReadStandbyStore(filepath.Join(replica,"store"),pub,identity,ackPub)
		if err!=nil{t.Fatal(err)};return cp.Ledger
	}
	// Node effects here use real signed requests, journal and SQLite; only
	// the node transport is in-process. The standby link is actual OpenSSH.
	nd:=filepath.Join(root,"node");if e=os.Mkdir(nd,0700);e!=nil{t.Fatal(e)}
	db:=filepath.Join(nd,"db")
	meter,e:=quota.Create(ctx,db,node.ID,"store");if e!=nil{t.Fatal(e)}
	defer meter.Close()
	if e=meter.FinishBootstrap(db);e!=nil{t.Fatal(e)}
	j:=fileJournal{nd};m:=testMeter{meter,"DE"}
	var gid string
	var calls,opens,closes int
	var dropAfter string
	transport:=func(_ context.Context,n sharedquota.Node,raw []byte)([]byte,error){
		calls++
		if q,e:=sharedquota.VerifyReadyRequest(raw,pub,n.ID,time.Now());e==nil{return sharedquota.ReadyReply(q,nk,func()error{return nil})}
		q,e:=sharedquota.VerifyRequest(raw,pub,n.ID,time.Now());if e!=nil{return nil,e}
		a:=remote().Account(id);g:=a.Allocation(q.Grant.ID)
		if g==nil||g.Grant!=q.Grant||a.AvailableGB()!=3{t.Fatal("node effect preceded durable matching escrow")}
		if q.Action=="open"{opens++;if g.State!="pending"{t.Fatal("open not durably reserved")}}
		if q.Action=="close"{closes++;if g.State!="closing"{t.Fatal("close intent not replicated")}}
		r,e:=sharedquota.Execute(j,m,q,time.Now());if e!=nil{return nil,e}
		if q.Action==dropAfter{auth(false);dropAfter=""}
		return sharedquota.Sign(r,nk)
	}
	httpStatus:=func()int{w:=httptest.NewRecorder();subscriptionHandler(dir).ServeHTTP(w,httptest.NewRequest("GET","/sub/"+token+".json",nil));return w.Code}
	auth(false)
	if e=managerEdit(dir,func(l *sharedquota.Ledger)error{var err error;gid,err=l.Allocate(id,node.ID,7,time.Now());return err});e==nil{t.Fatal("allocation returned success with disconnected standby")}
	if got,_,e:=loadManagerRaw(dir);e!=nil||got.Account(id).AvailableGB()!=10{t.Fatal("unacknowledged reservation published",e)}
	if httpStatus()!=503{t.Fatal("pending HA state served stale feed")}
	if e=reconcile(ctx,dir,transport);e==nil||calls!=0{t.Fatal("disconnected standby allowed node effects")}
	auth(true);dropAfter="open"
	if e=reconcile(ctx,dir,transport);e==nil||opens!=1{t.Fatal("expected one open and lost standby receipt replication",e)}
	if got,_,e:=loadManagerRaw(dir);e!=nil||got.Account(id).Allocation(gid).State!="pending"||got.Account(id).AvailableGB()!=3{t.Fatal("open receipt changed unacknowledged local state",e)}
	if httpStatus()!=503{t.Fatal("pending open receipt exposed feed")}
	auth(true)
	if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)}
	got,_,e:=loadManager(dir);if e!=nil{t.Fatal(e)}
	a:=got.Account(id)
	if a.Token!=token||a.Period!=period||a.Allocation(gid).State!="active"||a.AvailableGB()!=3||opens!=1||httpStatus()!=200{t.Fatal("exact recovery lost account or duplicated open")}
	r,e:=j.Load(gid);if e!=nil||r==nil{t.Fatal("node grant missing",e)}
	k:=quota.Key{Account:r.LocalAccount(),Period:r.LocalPeriod()}
	if e=meter.ReserveNative(ctx,k,"fixture-used","up",2*sharedquota.GiB);e!=nil{t.Fatal(e)}
	if e=meter.Settle(ctx,k,"fixture-used",2*sharedquota.GiB);e!=nil{t.Fatal(e)}
	if e=managerEdit(dir,func(l *sharedquota.Ledger)error{return l.Release(id,gid)});e!=nil{t.Fatal(e)}
	dropAfter="close"
	if e=reconcile(ctx,dir,transport);e==nil||closes!=1{t.Fatal("expected close receipt replication failure",e)}
	if got,_,e:=loadManagerRaw(dir);e!=nil||got.Account(id).AvailableGB()!=3||got.Account(id).Allocation(gid).State!="closing"{t.Fatal("released escrow without committed final receipt",e)}
	if remote().Account(id).AvailableGB()!=3||httpStatus()!=503{t.Fatal("unreplicated closure became visible")}
	auth(true)
	if e=reconcile(ctx,dir,transport);e!=nil{t.Fatal(e)}
	got,_,e=loadManager(dir);if e!=nil{t.Fatal(e)}
	a=got.Account(id);ra:=remote().Account(id)
	if a.Token!=token||a.Period!=period||a.AvailableGB()!=8||a.Confirmed()!=2*sharedquota.GiB||a.Allocation(gid).State!="closed"||closes!=1||
		ra.AvailableGB()!=a.AvailableGB()||ra.Confirmed()!=a.Confirmed(){t.Fatal("signed final receipt recovery or escrow incorrect")}
	// Final acknowledged checkpoint and durable local planned freeze.
	if e=freezeManagerPreview(ctx,dir);e!=nil{t.Fatal(e)}
	if _,e=coordinatorServiceController(dir);e==nil{t.Fatal("frozen primary passed service gate")}
	pos,e:=p.Position(dir);if e!=nil||!pos.Frozen{t.Fatal("freeze not committed",e)}
	if remote().Account(id).AvailableGB()!=8||httpStatus()!=503{t.Fatal("freeze lost escrow or exposed old publication")}
	if e=managerEdit(dir,func(*sharedquota.Ledger)error{t.Fatal("frozen mutation ran");return nil});e==nil{t.Fatal("frozen manager mutation accepted")}
	if e=reconcile(ctx,dir,func(context.Context,sharedquota.Node,[]byte)([]byte,error){t.Fatal("frozen reconcile reached node");return nil,nil});e==nil{t.Fatal("frozen reconcile accepted")}
	// Actual restricted OpenSSH terminal seal after planned freeze.
	candidate:=filepath.Join(root,"candidate")
	successor,e:=initCandidate(ctx,candidate);if e!=nil{t.Fatal(e)}
	if again,x:=initCandidate(ctx,candidate);x!=nil||!bytes.Equal(again,successor){t.Fatal("candidate key retry changed identity",x)}
	successorKey,e:=readSeed(filepath.Join(candidate,managerSuccessorKey));if e!=nil{t.Fatal(e)}
	auth(false)
	if e=handoverManagerPreview(ctx,dir,successor);e==nil{t.Fatal("disconnected standby sealed handover")}
	pos,e=p.Position(dir);if e!=nil||!pos.HandoverPrepared||pos.HandoverSealed{t.Fatal("queued handover proof was lost",e)}
	auth(true)
	if e=handoverManagerPreview(ctx,dir,successor);e!=nil{t.Fatal(e)}
	pos,e=p.Position(dir);if e!=nil||!pos.HandoverSealed{t.Fatal("actual SSH terminal seal not verified",e)}
	if remote().Account(id).AvailableGB()!=8||httpStatus()!=503{t.Fatal("handover lost escrow or reactivated old feed")}
	next,digest,e:=sharedquota.SealStandbyCheckpoint(remote(),key,identity.Recipient(),pos.Sequence+1,pos.Digest);if e!=nil{t.Fatal(e)}
	if _,e=p.Deliver(ctx,pos.Sequence+1,pos.Digest,digest,next);e==nil{t.Fatal("sealed standby accepted further checkpoint")}
	// The production agent dispatch now enforces a durable node-local fence.
	// Use the exact terminal checkpoint received over real SSH above. Node
	// transport remains in-process, holding the same write.lock as nodes agent.
	cp,proof,e:=sharedquota.ReadSealedStandbyHandover(filepath.Join(replica,"store"),pub,identity,ackPub)
	if e!=nil{t.Fatal(e)}
	now:=time.Now()
	fence,e:=sharedquota.NewNodeFenceRequest(proof,pub,node.ID,successorKey,now);if e!=nil{t.Fatal(e)}
	readyCalls:=0
	dispatch:=func(raw []byte)([]byte,error){
		t.Helper()
		u,err:=lockDirectory(nd);if err!=nil{t.Fatal(err)};defer u()
		return executeSharedNodeAgent(nd,node.ID,pub,nk,raw,m,func()error{readyCalls++;return nil},time.Now())
	}
	q:=sharedquota.ReadyRequest{Version:1,Kind:"readiness",Nonce:sharedquota.ID(),Issued:now.Unix(),Controller:l.Controller,Node:node.ID}
	oldReady,e:=sharedquota.Sign(q,key);if e!=nil{t.Fatal(e)}
	if _,e=dispatch(fence);e==nil{t.Fatal("untrusted standby fenced node")}
	if r,e:=dispatch(oldReady);e!=nil||sharedquota.VerifyReadyReport(r,np,q)!=nil||readyCalls!=1{t.Fatal("rejected fence disrupted old agent",e)}
	u,e:=lockDirectory(nd);if e!=nil{t.Fatal(e)}
	e=sharedquota.PinNodeStandby(nd,pub,node.ID,identity.Recipient(),ackPub);u();if e!=nil{t.Fatal(e)}
	receipt,e:=dispatch(fence);if e!=nil{t.Fatal(e)}
	if e=sharedquota.VerifyAllNodeFences(cp.Ledger,proof,pub,map[string]sharedquota.NodeFenceEvidence{node.ID:{Request:fence,Receipt:receipt}},now);e!=nil{t.Fatal(e)}
	// Independently attest the exact terminal checkpoint and all node fences.
	// Transport of the terminal seal was real SSH; the local preparation
	// uses that same durable store, and the actual agent dispatch is tested.
	// Stage owner-local custody before any ceremony effect.
	nextIdentity,e:=age.GenerateX25519Identity();if e!=nil{t.Fatal(e)}
	nextACK,nextKey,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
	nextRaw,e:=os.ReadFile("/root/standby-wrong-key");if e!=nil{t.Fatal(e)}
	nextSigner,e:=ssh.ParsePrivateKey(nextRaw);if e!=nil{t.Fatal(e)}
	_,nodeSSHKey,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
	nodeSigner,e:=ssh.NewSignerFromKey(nodeSSHKey);if e!=nil{t.Fatal(e)}
	nodePEM,e:=ssh.MarshalPrivateKey(nodeSSHKey,"fixture");if e!=nil{t.Fatal(e)}
	nodePin:=successorPeerPin{Address:net.JoinHostPort(node.Host,strconv.Itoa(node.Port)),User:"root",HostKey:hostKey.Marshal(),TransportKey:nodeSigner.PublicKey().Marshal()}
	replicaPin:=successorPeerPin{Address:"127.0.0.1:22222",User:"root",HostKey:hostKey.Marshal(),TransportKey:nextSigner.PublicKey().Marshal()}
	custody:=candidateCustody{Version:1,Recipient:nextIdentity.Recipient().String(),ACK:nextACK,Replica:replicaPin,Nodes:map[string]successorPeerPin{node.ID:nodePin}}
	custodyRaw,e:=json.Marshal(custody);if e!=nil{t.Fatal(e)}
	for name,data:=range map[string][]byte{candidateCustodyName:custodyRaw,managerSuccessorTransportKey:nextRaw,managerSuccessorNodePrefix+node.ID+".key":pem.EncodeToMemory(nodePEM)}{
		if e=privateCreate(filepath.Join(candidate,name),data);e!=nil{t.Fatal(e)}
	}
	ceremonyCalls:=0
	ceremonyNode:=func(_ context.Context,p sharedquota.StandbySSHPeer,raw []byte)([]byte,error){
		ceremonyCalls++
		if p.Address!=nodePin.Address||!bytes.Equal(p.Signer.PublicKey().Marshal(),nodePin.TransportKey){t.Fatal("ceremony used wrong custody")}
		return dispatch(raw)
	}
	// Fail before any network effects when custody is incomplete.
	nodeKeyPath:=filepath.Join(candidate,managerSuccessorNodePrefix+node.ID+".key")
	if e=os.Rename(nodeKeyPath,nodeKeyPath+".lost");e!=nil{t.Fatal(e)}
	if e=prepareCandidate(ctx,candidate,replica,ceremonyNode);e==nil||ceremonyCalls!=0{t.Fatal("missing custody allowed ceremony")}
	if e=os.Rename(nodeKeyPath+".lost",nodeKeyPath);e!=nil{t.Fatal(e)}
	// A forged fence receipt cannot prepare the independent certificate.
	if e=prepareCandidate(ctx,candidate,replica,func(context.Context,sharedquota.StandbySSHPeer,[]byte)([]byte,error){return []byte("fake"),nil});e==nil{t.Fatal("forged fence allowed candidate preparation")}
	if _,e=os.Stat(filepath.Join(candidate,candidateCertName));!os.IsNotExist(e){t.Fatal("failed preparation published certificate",e)}
	if e=prepareCandidate(ctx,candidate,replica,ceremonyNode);e!=nil{t.Fatal(e)}
	cert,e:=os.ReadFile(filepath.Join(candidate,candidateCertName));if e!=nil{t.Fatal(e)}
	if e=prepareCandidate(ctx,candidate,replica,ceremonyNode);e!=nil{t.Fatal("candidate exact preparation retry failed",e)}
	if again,x:=os.ReadFile(filepath.Join(candidate,candidateCertName));x!=nil||!bytes.Equal(again,cert){t.Fatal("candidate replaced certificate",x)}
	// Local plan changes cannot switch the trust chain after a fence.
	changed:=custody;otherIdentity,e:=age.GenerateX25519Identity();if e!=nil{t.Fatal(e)};changed.Recipient=otherIdentity.Recipient().String()
	badPlan,e:=json.Marshal(changed);if e!=nil{t.Fatal(e)}
	path:=filepath.Join(candidate,candidateCustodyName)
	if e=os.WriteFile(path,badPlan,0600);e!=nil{t.Fatal(e)}
	beforeCalls:=ceremonyCalls
	if e=prepareCandidate(ctx,candidate,replica,ceremonyNode);e==nil||beforeCalls!=ceremonyCalls{t.Fatal("changed custody reached nodes")}
	if e=os.WriteFile(path,custodyRaw,0600);e!=nil{t.Fatal(e)}
	if _,_,e=loadManager(candidate);e==nil{t.Fatal("prepared candidate became writer")}
	if _,e=coordinatorServiceController(candidate);e==nil{t.Fatal("prepared candidate passed persistent service gate")}
	request,e:=sharedquota.NewNodePrepareRequest(proof,pub,cert,node.ID,successorKey,now);if e!=nil{t.Fatal(e)}
	prepared,e:=dispatch(request);if e!=nil{t.Fatal(e)}
	if e=sharedquota.VerifyAllNodePreparations(cp.Ledger,proof,pub,cert,map[string]sharedquota.NodePreparedEvidence{node.ID:{Request:request,Receipt:prepared}},now);e!=nil{t.Fatal(e)}
	// Real agent dispatch for epoch-one activation after the independent
	// genesis ACK. The original signer and all ordinary grant requests
	// stay fenced; only the distinct epoch readiness path may run.
	{
		var err error
		receiver:=sharedquota.SuccessorGenesisReceiverDirectory
		nextDir:=filepath.Join(receiver,"store")
		if err=os.MkdirAll(nextDir,0700);err!=nil{t.Fatal(err)}
		proofJSON,err:=sharedquota.SuccessorGenesisHandoverJSON(proof,pub);if err!=nil{t.Fatal(err)}
		for name,data:=range map[string][]byte{"old-controller.pub":pub,"handover.json":proofJSON,"successor.cert":cert,"age.key":[]byte(nextIdentity.String()+"\n"),"ack.key":nextKey.Seed()}{
			if err=privateCreate(filepath.Join(receiver,name),data);err!=nil{t.Fatal(err)}
		}
		nextLine,err:=sharedquota.SuccessorGenesisAuthorizedKeyLine(nextSigner.PublicKey());if err!=nil{t.Fatal(err)}
		authNext:=func(on bool){t.Helper();var data []byte;if on{data=[]byte(nextLine)};if err:=os.WriteFile("/root/.ssh/authorized_keys",data,0600);err!=nil{t.Fatal(err)}}
		authNext(true)
		peer:=sharedquota.StandbySSHPeer{Address:"127.0.0.1:22222",User:"root",HostKey:hostKey,Signer:nextSigner}
		if _,err=sharedquota.SendSuccessorPreparation(ctx,peer,oldReady);err==nil{t.Fatal("preparation transport accepted legacy frame")}
		if _,err=sharedquota.SendSuccessorPreparation(ctx,peer,fence);err==nil{t.Fatal("replica capability accepted node fence command")}

		// First actual genesis send may complete but activation is not yet
		// authorized on the node. The exact outbox and ACK remain durable.
		if err=bootstrapCandidate(ctx,candidate,replica,ceremonyNode,ceremonyNode);err==nil{t.Fatal("unpinned node allowed candidate bootstrap")}
		if _,err=os.Stat(filepath.Join(candidate,managerSuccessorProfileName));!os.IsNotExist(err){t.Fatal("failed activation published profile",err)}
		genesis,ack,err:=sharedquota.ReadSuccessorGenesis(nextDir,proof,pub,cert,nextIdentity,nextACK);if err!=nil{t.Fatal(err)}
		digest:=genesis.Digest
		epoch,err:=sharedquota.NewSuccessorEpoch(proof,pub,cert,nextIdentity.Recipient(),nextACK,digest,ack);if err!=nil{t.Fatal(err)}
		activate,err:=epoch.NewNodeActivationRequest(node.ID,successorKey,now);if err!=nil{t.Fatal(err)}
		ready,err:=epoch.NewNodeReadinessRequest(node.ID,successorKey,now);if err!=nil{t.Fatal(err)}
		if _,err=dispatch(activate);err==nil{t.Fatal("unpinned epoch activated through agent")}
		u,err:=lockDirectory(nd);if err!=nil{t.Fatal(err)}
		err=sharedquota.PinNodeSuccessorReplica(nd,pub,node.ID,np,nextIdentity.Recipient(),nextACK,now);u();if err!=nil{t.Fatal(err)}
		if _,err=dispatch(ready);err==nil||readyCalls!=1{t.Fatal("readiness before activation")}
		a,err:=dispatch(activate);if err!=nil{t.Fatal(err)}
		activations:=map[string]sharedquota.NodeActivatedEvidence{node.ID:{Request:activate,Receipt:a}}
		if err=epoch.VerifyAllNodeActivations(cp.Ledger,activations,now);err!=nil{t.Fatal(err)}
		r,err:=dispatch(ready);if err!=nil||epoch.VerifyNodeReadiness(node.ID,ready,r,now)!=nil||readyCalls!=2{t.Fatal("epoch readiness failed through agent",err)}
		bootstrap:=filepath.Join(candidate,candidateBootstrapName);journalDir:=filepath.Join(candidate,managerSuccessorJournalName)
		// Preserve the independent missing/stale/exact receipt tests in a
		// separate staging-only journal. This is not a second writer.
		checkDir:=filepath.Join(root,"authority-check")
		if err=os.Mkdir(checkDir,0700);err!=nil{t.Fatal(err)}
		check:=sharedquota.SuccessorEpochJournal{Epoch:epoch,Signer:successorKey}
		if err=check.Init(checkDir,bootstrap,cp.Ledger);err!=nil{t.Fatal(err)}
		if err=check.ActivateNodeAuthority(checkDir,nil,now);err==nil{t.Fatal("missing node activation receipts accepted")}
		if err=check.ActivateNodeAuthority(checkDir,activations,now.Add(4*time.Minute));err==nil{t.Fatal("stale activation evidence accepted")}
		if err=check.ActivateNodeAuthority(checkDir,activations,now);err!=nil{t.Fatal(err)}
		if err=check.ActivateNodeAuthority(checkDir,activations,now.Add(4*time.Minute));err!=nil{t.Fatal("durable activation recovery failed",err)}
		// Lose a fresh activation response after the node durably accepts it.
		// A repeat uses the same genesis ACK and does not publish early.
		if err=bootstrapCandidate(ctx,candidate,replica,ceremonyNode,func(c context.Context,p sharedquota.StandbySSHPeer,raw []byte)([]byte,error){
			if _,x:=ceremonyNode(c,p,raw);x!=nil{return nil,x};return nil,os.ErrDeadlineExceeded
		});err==nil{t.Fatal("lost node activation response published candidate")}
		if _,err=os.Stat(filepath.Join(candidate,managerSuccessorProfileName));!os.IsNotExist(err){t.Fatal("uncertain activation published profile",err)}
		if err=bootstrapCandidate(ctx,candidate,replica,ceremonyNode,ceremonyNode);err!=nil{t.Fatal("candidate bootstrap retry failed",err)}
		if err=bootstrapCandidate(ctx,candidate,replica,ceremonyNode,ceremonyNode);err!=nil{t.Fatal("candidate completed retry failed",err)}
		drop:=true
		sj:=sharedquota.SuccessorEpochJournal{Epoch:epoch,Signer:successorKey,Deliver:func(c context.Context,seq uint64,prev,digest,ledgerSHA string,wire []byte)([]byte,error){
			v,x:=epoch.SendCheckpoint(c,peer,seq,prev,digest,ledgerSHA,wire)
			if x==nil&&drop{return nil,os.ErrDeadlineExceeded};return v,x
		}}
		candidateHTTP:=func()*httptest.ResponseRecorder{w:=httptest.NewRecorder();subscriptionHandler(candidate).ServeHTTP(w,httptest.NewRequest("GET","/sub/"+token+".json",nil));return w}
		if candidateHTTP().Code!=503{t.Fatal("genesis published before operational health reset")}
		if err=privateCreate(filepath.Join(candidate,"manager.key"),key.Seed());err!=nil{t.Fatal(err)}
		if _,err=loadManagerSuccessor(candidate);err==nil{t.Fatal("mixed manager authority accepted")}
		if err=os.Remove(filepath.Join(candidate,"manager.key"));err!=nil{t.Fatal(err)}

		if err=sj.StartOperational(ctx,journalDir,now);err==nil{t.Fatal("lost startup ACK reported success")}
		if candidateHTTP().Code!=503{t.Fatal("pending startup published")}
		drop=false
		if err=sj.StartOperational(ctx,journalDir,now);err!=nil{t.Fatal(err)}
		if candidateHTTP().Code!=200{t.Fatal("committed reset did not publish")}
		if !bytes.Contains(candidateHTTP().Body.Bytes(),[]byte(`"items":[]`)){t.Fatal("startup reset exposed old routes")}

		drop=true
		head,err:=sj.ReadCommitted(journalDir);if err!=nil{t.Fatal(err)}
		plan,err:=sj.ReadCommitted(journalDir);if err!=nil{t.Fatal(err)}
		if err=plan.Ledger.RecordHealth(node.ID,true,now);err!=nil{t.Fatal(err)}
		gr,err:=plan.Ledger.Allocate(id,node.ID,1,now);if err!=nil{t.Fatal(err)}
		open,err:=plan.Ledger.Request(id,gr,now);if err!=nil{t.Fatal(err)}
		if _,err=sj.AuthorizeNodeRequest(journalDir,open,now);err==nil{t.Fatal("uncommitted grant authorized")}
		if err=sj.Commit(ctx,journalDir,head.Ledger,plan.Ledger);err==nil{t.Fatal("lost ACK reported success")}
		if _,err=sj.AuthorizeNodeRequest(journalDir,open,now);err==nil{t.Fatal("pending journal authorized grant")}
		if rec,err:=j.Load(gr);err!=nil||rec!=nil{t.Fatal("lost ACK caused node effects",err)}
		drop=false
		if err=sj.Recover(ctx,journalDir);err!=nil{t.Fatal(err)}
		openWire,err:=sj.AuthorizeNodeRequest(journalDir,open,now);if err!=nil{t.Fatal(err)}
		bad:=append([]byte(nil),openWire...);bad[len(bad)-1]^=1
		if _,err=dispatch(bad);err==nil{t.Fatal("tampered grant authorization executed")}
		raw,err:=dispatch(openWire);if err!=nil{t.Fatal(err)}
		var report sharedquota.Report
		if err=sharedquota.Verify(raw,np,&report);err!=nil||sharedquota.ValidateReport(report,open)!=nil{t.Fatal("invalid successor open receipt",err)}
		rec,err:=j.Load(gr);if err!=nil||rec==nil||rec.Phase!="active"{t.Fatal("successor failed to open actual node journal",err)}
		if _,err=dispatch(openWire);err!=nil{t.Fatal("same acknowledged open not idempotent",err)}
		rec2,err:=j.Load(gr);if err!=nil||rec2==nil||rec2.Password!=rec.Password||rec2.Token!=rec.Token{t.Fatal("open retry changed credentials",err)}
		usage:=quota.Key{Account:rec.LocalAccount(),Period:rec.LocalPeriod()}
		if err=meter.ReserveNative(ctx,usage,"epoch-used","up",100);err!=nil{t.Fatal(err)}
		if err=meter.Settle(ctx,usage,"epoch-used",100);err!=nil{t.Fatal(err)}
		head,err=sj.ReadCommitted(journalDir);if err!=nil{t.Fatal(err)}
		plan,err=sj.ReadCommitted(journalDir);if err!=nil{t.Fatal(err)}
		if err=plan.Ledger.Apply(open,report,now);err!=nil{t.Fatal(err)}
		if err=plan.Ledger.Release(id,gr);err!=nil{t.Fatal(err)}
		closeReq,err:=plan.Ledger.Request(id,gr,now);if err!=nil{t.Fatal(err)}
		if _,err=sj.AuthorizeNodeRequest(journalDir,closeReq,now);err==nil{t.Fatal("uncommitted closure authorized")}
		if err=sj.Commit(ctx,journalDir,head.Ledger,plan.Ledger);err!=nil{t.Fatal(err)}
		closeWire,err:=sj.AuthorizeNodeRequest(journalDir,closeReq,now);if err!=nil{t.Fatal(err)}
		raw,err=dispatch(closeWire);if err!=nil{t.Fatal(err)}
		// JSON decoding into a reused open receipt retains omitted feed fields.
		// Decode the signed closing receipt into a fresh value, just as
		// reconcile does for each response; validate every field normally.
		var closeReport sharedquota.Report
		if err=sharedquota.Verify(raw,np,&closeReport);err!=nil{t.Fatal("successor closure signature not proven",err)}
		if err=sharedquota.ValidateReport(closeReport,closeReq);err!=nil{t.Fatal("successor closure receipt not valid",err)}
		if closeReport.Confirmed!=100||closeReport.Pending!=0{t.Fatalf("actual successor closure usage not proven: confirmed=%d pending=%d",closeReport.Confirmed,closeReport.Pending)}
		if _,err=dispatch(openWire);err==nil{t.Fatal("older acknowledged open replayed after newer close")}
		head,err=sj.ReadCommitted(journalDir);if err!=nil{t.Fatal(err)}
		plan,err=sj.ReadCommitted(journalDir);if err!=nil{t.Fatal(err)}
		if plan.Ledger.Account(id).AvailableGB()!=7{t.Fatal("escrow released ahead of signed closure")}
		if err=plan.Ledger.Apply(closeReq,closeReport,now);err!=nil{t.Fatal(err)}
		if err=sj.Commit(ctx,journalDir,head.Ledger,plan.Ledger);err!=nil{t.Fatal(err)}
		final,_,err:=sharedquota.ReadSuccessorEpochHead(nextDir,proof,pub,cert,nextIdentity,nextACK);if err!=nil{t.Fatal(err)}
		fa:=final.Ledger.Account(id)
		if fa.Token!=token||fa.Period!=period||fa.Allocation(gr).State!="closed"||fa.Confirmed()!=2*sharedquota.GiB+100||fa.AvailableGB()!=7{t.Fatal("successor changed account or consumed escrow")}
		if _,err=sj.AuthorizeNodeRequest(journalDir,closeReq,now);err==nil{t.Fatal("closed grant authorized again")}
		// Exercise the actual manager edit/reconcile/feed path. The replica is
		// reached by real pinned SSH; only the node dispatch is injected.
		legacyTransport:=func(context.Context,sharedquota.Node,[]byte)([]byte,error){t.Fatal("successor used restored legacy SSH");return nil,nil}
		nodeCalls:=0
		epochTransport:=func(_ context.Context,p sharedquota.StandbySSHPeer,raw []byte)([]byte,error){
			nodeCalls++
			if p.Address!=nodePin.Address||!bytes.Equal(p.Signer.PublicKey().Marshal(),nodePin.TransportKey){t.Fatal("wrong node custody")}
			if !sharedquota.IsNodeEpochReadyRequest(raw)&&!sharedquota.IsNodeEpochGrantRequest(raw){t.Fatal("non-epoch request")}
			return dispatch(raw)
		}
		syncCandidate:=func()error{return reconcileWithSuccessorTransport(ctx,candidate,"",legacyTransport,epochTransport)}
		if err=syncCandidate();err!=nil{t.Fatal(err)}
		if controller,x:=coordinatorServiceController(candidate);x!=nil||controller!=l.Controller{t.Fatal("certified successor service authority rejected",x)}
		var runtimeGrant string
		if err=managerEdit(candidate,func(l *sharedquota.Ledger)error{var e error;runtimeGrant,e=l.Allocate(id,node.ID,1,time.Now());return e});err!=nil{t.Fatal(err)}
		authNext(false);beforeCalls:=nodeCalls
		if err=syncCandidate();err==nil||nodeCalls!=beforeCalls||candidateHTTP().Code!=503{t.Fatal("replica outage allowed successor effects or publication")}
		if _,err=coordinatorServiceController(candidate);err==nil{t.Fatal("pending replica outage passed service gate")}
		authNext(true)
		if err=syncCandidate();err!=nil{t.Fatal(err)}
		active,_,err:=loadManager(candidate);if err!=nil{t.Fatal(err)}
		ag:=active.Account(id).Allocation(runtimeGrant)
		if ag==nil||ag.State!="active"||active.Account(id).Token!=token||active.Account(id).Period!=period||candidateHTTP().Code!=200{t.Fatal("runtime grant or stable subscription missing")}
		if !bytes.Contains(candidateHTTP().Body.Bytes(),[]byte("DE")){t.Fatal("runtime subscription did not include active country")}
		if err=managerEdit(candidate,func(l *sharedquota.Ledger)error{return l.Release(id,runtimeGrant)});err!=nil{t.Fatal(err)}
		if err=syncCandidate();err!=nil{t.Fatal(err)}
		active,_,err=loadManager(candidate);if err!=nil{t.Fatal(err)}
		if active.Account(id).Allocation(runtimeGrant).State!="closed"||active.Account(id).AvailableGB()!=7||active.Account(id).Confirmed()!=2*sharedquota.GiB+100{t.Fatal("runtime closure lost accounting")}
		nodeKeyPath:=filepath.Join(candidate,managerSuccessorNodePrefix+node.ID+".key")
		if err=os.Rename(nodeKeyPath,nodeKeyPath+".lost");err!=nil{t.Fatal(err)}
		beforeCalls=nodeCalls
		if err=syncCandidate();err==nil||nodeCalls!=beforeCalls||candidateHTTP().Code!=503{t.Fatal("missing node custody fell back")}
		if _,err=coordinatorServiceController(candidate);err==nil{t.Fatal("missing node custody passed service gate")}
		if err=os.Rename(nodeKeyPath+".lost",nodeKeyPath);err!=nil{t.Fatal(err)}
		if _,err=sharedquota.SendSuccessorNode(ctx,peer,ready);err==nil{t.Fatal("replica SSH capability accepted node command")}
		if _,err=sharedquota.SendSuccessorNode(ctx,peer,oldReady);err==nil{t.Fatal("legacy node wire accepted by successor transport")}
		hw:=filepath.Join(nd,sharedquota.NodeSuccessorGrantHighwaterName)
		if err=os.Rename(hw,hw+".lost");err!=nil{t.Fatal(err)}
		if _,err=dispatch(closeWire);err==nil{t.Fatal("missing node highwater allowed grant")}
		if _,err=dispatch(activate);err==nil{t.Fatal("missing node highwater reset by activation")}
		if err=os.Rename(hw+".lost",hw);err!=nil{t.Fatal(err)}

	}
	expectedReadyCalls:=readyCalls
	if httpStatus()!=503{t.Fatal("preparation reopened old coordinator publication")}
	// Old and successor credentials must not issue regular agent commands.
	var newGrant=sharedquota.Grant{ID:sharedquota.ID(),Controller:l.Controller,Node:node.ID,Account:id,Period:period,GB:1,Expires:now.Add(time.Hour).Unix()}
	for _,signer:=range []ed25519.PrivateKey{key,successorKey}{
		q.Controller=sharedquota.BindingID(signer.Public().(ed25519.PublicKey))
		ready,e:=sharedquota.Sign(q,signer);if e!=nil{t.Fatal(e)}
		if _,e=dispatch(ready);e==nil{t.Fatal("fenced node returned regular readiness")}
		newGrant.Controller=q.Controller
		for _,action:=range []string{"open","inspect","close"}{
			raw,e:=sharedquota.Sign(sharedquota.Request{Version:1,Action:action,Nonce:sharedquota.ID(),Issued:now.Unix(),Grant:newGrant},signer);if e!=nil{t.Fatal(e)}
			if _,e=dispatch(raw);e==nil{t.Fatal("regular command accepted after fence",action)}
		}
	}
	if readyCalls!=expectedReadyCalls{t.Fatal("ordinary fenced readiness reached runtime")}
	if r,e:=j.Load(newGrant.ID);e!=nil||r!=nil{t.Fatal("fenced requests caused a journal effect",e)}
	if r,e:=j.Load(gid);e!=nil||r==nil||r.Final==nil||r.Final.Confirmed!=2*sharedquota.GiB{t.Fatal("node fence changed final usage receipt",e)}
	if remote().Account(id).AvailableGB()!=8{t.Fatal("fence changed escrow")}
	// A mismatched signed host/key profile or missing marker cannot disable HA.
	if e=os.Rename(filepath.Join(dir,managerStandbyProfileName),filepath.Join(dir,"fixture-profile.old"));e!=nil{t.Fatal(e)}
	if e=managerEdit(dir,func(*sharedquota.Ledger)error{t.Fatal("mutation ran with missing profile");return nil});e==nil{t.Fatal("missing profile silently disabled standby")}
	if httpStatus()!=503{t.Fatal("missing profile served stale state")}
}
