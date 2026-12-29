package sharedquota

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func TestSharedQuotaStandbyCheckpoint(t *testing.T) {
	pub,key,err:=ed25519.GenerateKey(rand.Reader);if err!=nil {t.Fatal(err)}
	identity,err:=age.GenerateX25519Identity();if err!=nil {t.Fatal(err)}
	other,err:=age.GenerateX25519Identity();if err!=nil {t.Fatal(err)}
	wrongPub,wrongKey,err:=ed25519.GenerateKey(rand.Reader);if err!=nil {t.Fatal(err)}
	now:=time.Now()
	l:=&Ledger{Version:1,Controller:BindingID(pub)}
	n:=Node{ID:ID(),Host:"192.0.2.1",Port:22,SSHKey:"/fixture/key",KnownHosts:"/fixture/known_hosts",PublicKey:wrongPub}
	if err=l.AddNode(n);err!=nil {t.Fatal(err)}
	id,err:=l.Create("account",10,now.Add(time.Hour));if err!=nil {t.Fatal(err)}
	if _,err=l.Allocate(id,n.ID,7,now);err!=nil {t.Fatal(err)}
	before,_:=json.Marshal(l)
	wire,digest,err:=SealStandbyCheckpoint(l,key,identity.Recipient(),1,"");if err!=nil {t.Fatal(err)}
	if bytes.Contains(wire,[]byte(l.Account(id).Token)) {t.Fatal("plaintext token in ciphertext")}
	cp,err:=OpenStandbyCheckpoint(wire,pub,identity,1,"");if err!=nil {t.Fatal(err)}
	back,_:=json.Marshal(cp.Ledger)
	if cp.Sequence!=1||cp.Digest!=digest||!bytes.Equal(before,back)||cp.Ledger.Account(id).AvailableGB()!=3 {t.Fatal("checkpoint lost identity, escrow or ledger state")}
	if _,err=OpenStandbyCheckpoint(wire,pub,other,1,"");err==nil {t.Fatal("wrong recipient accepted")}
	if _,err=OpenStandbyCheckpoint(wire,wrongPub,identity,1,"");err==nil {t.Fatal("wrong controller accepted")}
	if _,_,err=SealStandbyCheckpoint(l,wrongKey,identity.Recipient(),1,"");err==nil {t.Fatal("wrong signing key accepted")}
	if _,err=OpenStandbyCheckpoint(wire,pub,identity,2,digest);err==nil {t.Fatal("checkpoint replay accepted")}
	if err=l.RecordHealth(n.ID,true,now);err!=nil {t.Fatal(err)}
	second,d2,err:=SealStandbyCheckpoint(l,key,identity.Recipient(),2,digest);if err!=nil {t.Fatal(err)}
	if next,e:=OpenStandbyCheckpoint(second,pub,identity,2,digest);e!=nil||next.Digest!=d2 {t.Fatal("valid successor rejected",e)}
	if _,err=OpenStandbyCheckpoint(second,pub,identity,2,strings.Repeat("a",64));err==nil {t.Fatal("fork accepted")}
	if _,err=OpenStandbyCheckpoint(second,pub,identity,3,digest);err==nil {t.Fatal("gap accepted")}
	corrupt:=append([]byte(nil),second...);corrupt[len(corrupt)-1]^=1
	if _,err=OpenStandbyCheckpoint(corrupt,pub,identity,2,digest);err==nil {t.Fatal("modified ciphertext accepted")}
	l.Account(id).QuotaGB=1
	if _,_,err=SealStandbyCheckpoint(l,key,identity.Recipient(),3,d2);err==nil {t.Fatal("overallocated ledger accepted")}
}
