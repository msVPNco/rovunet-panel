//go:build linux

package sharedquota

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func TestStandbyDurableStore(t *testing.T) {
	controller,key,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil {t.Fatal(err)}
	standby,ackKey,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil {t.Fatal(err)}
	otherPub,otherKey,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil {t.Fatal(err)}
	identity,err:=age.GenerateX25519Identity()
	if err!=nil {t.Fatal(err)}
	otherIdentity,err:=age.GenerateX25519Identity()
	if err!=nil {t.Fatal(err)}
	dir:=filepath.Join(t.TempDir(),"store")
	if err=os.Mkdir(dir,0700);err!=nil {t.Fatal(err)}
	now:=time.Now()
	l:=&Ledger{Version:1,Controller:BindingID(controller)}
	n:=Node{ID:ID(),Host:"192.0.2.1",Port:22,SSHKey:"/fixture/key",KnownHosts:"/fixture/known_hosts",PublicKey:otherPub}
	if err=l.AddNode(n);err!=nil {t.Fatal(err)}
	id,err:=l.Create("account",10,now.Add(time.Hour))
	if err!=nil {t.Fatal(err)}
	if _,err=l.Allocate(id,n.ID,7,now);err!=nil {t.Fatal(err)}
	wire,d1,err:=SealStandbyCheckpoint(l,key,identity.Recipient(),1,"")
	if err!=nil {t.Fatal(err)}
	accept:=func(w []byte,seq uint64,prev string)([]byte,error) {
		return AcceptStandbyCheckpoint(dir,w,controller,identity,ackKey,seq,prev)
	}
	if _,err=accept(wire,1,"");err==nil {t.Fatal("uninitialized receiver accepted checkpoint")}
	if err=InitStandbyStore(dir,controller,identity,controller);err==nil {t.Fatal("non-independent ACK identity accepted")}
	if err=InitStandbyStore(dir,controller,identity,standby);err!=nil {t.Fatal(err)}
	if _,_,err=ReadStandbyStore(dir,controller,identity,standby);err==nil {t.Fatal("empty store returned a checkpoint")}
	if err=InitStandbyStore(dir,controller,identity,otherPub);err==nil {t.Fatal("standby pin replaced")}
	if _,err=AcceptStandbyCheckpoint(dir,wire,controller,identity,otherKey,1,"");err==nil {t.Fatal("wrong standby key accepted")}
	if _,err=AcceptStandbyCheckpoint(dir,wire,controller,otherIdentity,ackKey,1,"");err==nil {t.Fatal("wrong recipient accepted")}
	ack,err:=accept(wire,1,"")
	if err!=nil {t.Fatal(err)}
	if err=VerifyStandbyACK(ack,controller,identity.Recipient(),standby,1,"",d1);err!=nil {t.Fatal(err)}
	if VerifyStandbyACK(ack,controller,identity.Recipient(),otherPub,1,"",d1)==nil ||
		VerifyStandbyACK(ack,otherPub,identity.Recipient(),standby,1,"",d1)==nil ||
		VerifyStandbyACK(ack,controller,otherIdentity.Recipient(),standby,1,"",d1)==nil ||
		VerifyStandbyACK(ack,controller,identity.Recipient(),standby,1,"",strings.Repeat("a",64))==nil ||
		VerifyStandbyACK(ack,controller,identity.Recipient(),standby,2,d1,d1)==nil {
		t.Fatal("ACK accepted for different pins, digest or sequence")
	}
	corrupt:=append([]byte(nil),ack...)
	corrupt[len(corrupt)-1]^=1
	if VerifyStandbyACK(corrupt,controller,identity.Recipient(),standby,1,"",d1)==nil {t.Fatal("corrupt ACK accepted")}
	cp,reopenedACK,err:=ReadStandbyStore(dir,controller,identity,standby)
	if err!=nil {t.Fatal(err)}
	before,_:=json.Marshal(l)
	after,_:=json.Marshal(cp.Ledger)
	if cp.Sequence!=1 || cp.Digest!=d1 || !bytes.Equal(ack,reopenedACK) || !bytes.Equal(before,after) || cp.Ledger.Account(id).AvailableGB()!=3 {
		t.Fatal("durable state lost account identity or escrow")
	}
	statePath:=filepath.Join(dir,standbyStateName)
	raw,err:=os.ReadFile(statePath)
	if err!=nil {t.Fatal(err)}
	info,err:=os.Stat(statePath)
	if err!=nil || info.Mode().Perm()!=0600 || bytes.Contains(raw,[]byte(l.Account(id).Token)) {t.Fatal("unsafe or plaintext state")}
	again,dAgain,err:=SealStandbyCheckpoint(l,key,identity.Recipient(),1,"")
	if err!=nil || dAgain!=d1 {t.Fatal("checkpoint retry identity",err)}
	if retry,e:=accept(again,1,"");e!=nil || !bytes.Equal(retry,ack) {t.Fatal("exact re-encrypted retry failed",e)}
	unchanged,err:=os.ReadFile(statePath)
	if err!=nil || !bytes.Equal(raw,unchanged) {t.Fatal("retry rewrote committed state")}
	if err=l.RecordHealth(n.ID,true,now);err!=nil {t.Fatal(err)}
	wire2,d2,err:=SealStandbyCheckpoint(l,key,identity.Recipient(),2,d1)
	if err!=nil {t.Fatal(err)}
	if _,err=accept(wire2,3,d1);err==nil {t.Fatal("gap accepted")}
	fork,_,err:=SealStandbyCheckpoint(l,key,identity.Recipient(),2,strings.Repeat("a",64))
	if err!=nil {t.Fatal(err)}
	if _,err=accept(fork,2,strings.Repeat("a",64));err==nil {t.Fatal("fork accepted")}
	// Simulate actual crash boundary: the fsynced pending record exists,
	// but the old highwater is still committed. Release and reopen lock.
	pins,err:=makeStandbyPins(controller,identity.Recipient(),standby)
	if err!=nil {t.Fatal(err)}
	ack2,err:=sealStandbyACK(pins,ackKey,2,d1,d2)
	if err!=nil {t.Fatal(err)}
	lock,err:=lockStandbyStore(dir)
	if err!=nil {t.Fatal(err)}
	r:=&standbyRecord{Version:1,Pins:pins,Sequence:2,Previous:d1,Digest:d2,Wire:wire2,ACK:ack2}
	if err=publishStandbyRecord(lock,standbyPendingName,r);err!=nil {lock.Close();t.Fatal(err)}
	if err=publishStandbyRecord(lock,standbyPendingName,r);err==nil {lock.Close();t.Fatal("pending replaced")}
	if _,err=accept(wire2,2,d1);err==nil {lock.Close();t.Fatal("conflicting writer entered locked store")}
	if err=lock.Close();err!=nil {t.Fatal(err)}
	if _,_,err=ReadStandbyStore(dir,controller,identity,standby);err==nil {t.Fatal("inspection used stale state during pending recovery")}
	if _,err=accept(wire,1,"");err==nil {t.Fatal("old retry ignored pending successor")}
	if err=l.RecordHealth(n.ID,false,now.Add(time.Second));err!=nil {t.Fatal(err)}
	conflict,_,err:=SealStandbyCheckpoint(l,key,identity.Recipient(),2,d1)
	if err!=nil {t.Fatal(err)}
	if _,err=accept(conflict,2,d1);err==nil {t.Fatal("different successor replaced pending")}
	if retry,e:=accept(wire2,2,d1);e!=nil || !bytes.Equal(retry,ack2) {t.Fatal("durable recovery failed",e)}
	cp,reopenedACK,err=ReadStandbyStore(dir,controller,identity,standby)
	if err!=nil || cp.Sequence!=2 || cp.Digest!=d2 || !bytes.Equal(reopenedACK,ack2) || cp.Ledger.Account(id).AvailableGB()!=3 {t.Fatal("recovered highwater or escrow mismatch",err)}
	if _,err=os.Stat(filepath.Join(dir,standbyPendingName));!os.IsNotExist(err) {t.Fatal("pending not consumed")}
	if _,err=accept(wire,1,"");err==nil {t.Fatal("replay accepted after recovery")}
	if _,err=accept(conflict,2,d1);err==nil {t.Fatal("committed fork accepted")}
	if err=InitStandbyStore(dir,controller,identity,standby);err!=nil {t.Fatal(err)}
	if _,err=accept(wire,1,"");err==nil {t.Fatal("initialization reset highwater")}
	// Reject unsafe or lost state; don't overwrite or silently reinitialize.
	if err=os.Chmod(statePath,0644);err!=nil {t.Fatal(err)}
	if _,err=accept(wire2,2,d1);err==nil {t.Fatal("unsafe state mode accepted")}
	if err=os.Chmod(statePath,0600);err!=nil {t.Fatal(err)}
	saved,err:=os.ReadFile(statePath)
	if err!=nil {t.Fatal(err)}
	if err=os.WriteFile(statePath,[]byte("corrupt"),0600);err!=nil {t.Fatal(err)}
	if err=InitStandbyStore(dir,controller,identity,standby);err==nil {t.Fatal("corrupt state reset")}
	if _,err=accept(wire2,2,d1);err==nil {t.Fatal("corrupt state overwritten")}
	if err=os.WriteFile(statePath,saved,0600);err!=nil {t.Fatal(err)}
	if err=os.Rename(statePath,statePath+".old");err!=nil {t.Fatal(err)}
	if _,err=accept(wire2,2,d1);err==nil {t.Fatal("missing highwater silently reinitialized")}
	if err=InitStandbyStore(dir,controller,identity,standby);err==nil {t.Fatal("foreign state ignored during init")}
	if err=os.Symlink(statePath+".old",statePath);err!=nil {t.Fatal(err)}
	if _,err=accept(wire2,2,d1);err==nil {t.Fatal("symlinked state accepted")}
}

func TestStandbyStorePrivateInit(t *testing.T) {
	controller,_,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil {t.Fatal(err)}
	standby,_,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil {t.Fatal(err)}
	identity,err:=age.GenerateX25519Identity()
	if err!=nil {t.Fatal(err)}
	parent:=t.TempDir()
	dir:=filepath.Join(parent,"store")
	if err=os.Mkdir(dir,0700);err!=nil {t.Fatal(err)}
	if err=os.Chmod(dir,0755);err!=nil {t.Fatal(err)}
	if err=InitStandbyStore(dir,controller,identity,standby);err==nil {t.Fatal("public directory accepted")}
	if err=os.Chmod(dir,0700);err!=nil {t.Fatal(err)}
	link:=filepath.Join(parent,"link")
	if err=os.Symlink(dir,link);err!=nil {t.Fatal(err)}
	if err=InitStandbyStore(link+"/",controller,identity,standby);err==nil {t.Fatal("symlinked directory accepted")}
	// A crash before publishing a complete record may leave a private
	// unreferenced stage. It is never adopted as a checkpoint.
	orphan:=filepath.Join(dir,standbyTempPrefix+strings.Repeat("a",32))
	if err=os.WriteFile(orphan,[]byte("partial"),0600);err!=nil {t.Fatal(err)}
	if err=InitStandbyStore(dir,controller,identity,standby);err!=nil {t.Fatal(err)}
	if _,_,err=ReadStandbyStore(dir,controller,identity,standby);err==nil {t.Fatal("orphan adopted")}
}
