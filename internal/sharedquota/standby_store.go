//go:build linux

package sharedquota

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

// This receiver is deliberately separate from the operational ledger. It
// cannot serve subscriptions, issue grants or change the coordinator role.
const standbyACKPurpose = "rovunet/coordinator-standby-durable-ack/v1"
const standbyStateName = "checkpoint.json"
const standbyPendingName = "pending.json"
const standbyTempPrefix = ".checkpoint-stage-"
const maxStandbyRecord = 2*maxStandbyWire + 4096

type standbyPins struct {
	Controller string `json:"controller_key"`
	Recipient string `json:"recipient"`
	Standby string `json:"standby_key"`
}

type standbyACKBody struct {
	Version int `json:"version"`
	Purpose string `json:"purpose"`
	Pins standbyPins `json:"pins"`
	Sequence uint64 `json:"sequence"`
	Previous string `json:"previous"`
	Digest string `json:"digest"`
}

type standbyRecord struct {
	Version int `json:"version"`
	Pins standbyPins `json:"pins"`
	Sequence uint64 `json:"sequence"`
	Previous string `json:"previous"`
	Digest string `json:"digest"`
	Wire []byte `json:"wire"`
	ACK []byte `json:"ack"`
}

func makeStandbyPins(controller ed25519.PublicKey, recipient *age.X25519Recipient, standby ed25519.PublicKey) (standbyPins, error) {
	if len(controller)!=ed25519.PublicKeySize || len(standby)!=ed25519.PublicKeySize || recipient==nil || bytes.Equal(controller,standby) {
		return standbyPins{},errors.New("invalid or non-independent standby pins")
	}
	return standbyPins{Controller:hex.EncodeToString(controller),Recipient:recipient.String(),Standby:hex.EncodeToString(standby)},nil
}

func standbyACKPayload(pins standbyPins, sequence uint64, previous,digest string) ([]byte,error) {
	if !standbyPosition(sequence,previous) || !standbyPosition(2,digest) {
		return nil,errors.New("invalid standby ACK position")
	}
	return json.Marshal(standbyACKBody{Version:1,Purpose:standbyACKPurpose,Pins:pins,Sequence:sequence,Previous:previous,Digest:digest})
}

func sealStandbyACK(pins standbyPins,key ed25519.PrivateKey,sequence uint64,previous,digest string) ([]byte,error) {
	if len(key)!=ed25519.PrivateKeySize || hex.EncodeToString(key.Public().(ed25519.PublicKey))!=pins.Standby {
		return nil,errors.New("invalid standby ACK key")
	}
	body,err:=standbyACKPayload(pins,sequence,previous,digest)
	if err!=nil {return nil,err}
	return json.Marshal(standbyEnvelope{Body:body,Signature:ed25519.Sign(key,body)})
}

// VerifyStandbyACK requires independently pinned full public keys and the
// exact expected checkpoint position and digest. An ACK is not a fence.
func VerifyStandbyACK(raw []byte,controller ed25519.PublicKey,recipient *age.X25519Recipient,standby ed25519.PublicKey,sequence uint64,previous,digest string) error {
	pins,err:=makeStandbyPins(controller,recipient,standby)
	if err!=nil {return err}
	body,err:=standbyACKPayload(pins,sequence,previous,digest)
	if err!=nil {return err}
	var env standbyEnvelope
	if len(raw)>4096 || !standbyCanonical(raw,&env) || !bytes.Equal(env.Body,body) || !ed25519.Verify(standby,body,env.Signature) {
		return errors.New("invalid standby durable ACK")
	}
	return nil
}

// Lock the actual private directory and use only descriptor-relative
// operations. The caller must provision it under a trusted local parent.
func lockStandbyStore(dir string) (*os.File,error) {
	fd,err:=unix.Open(filepath.Clean(dir),unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0)
	if err!=nil {return nil,err}
	f:=os.NewFile(uintptr(fd),"standby-store")
	var st unix.Stat_t
	if err=unix.Fstat(fd,&st);err!=nil || st.Mode&07777!=0700 || st.Uid!=uint32(os.Geteuid()) {
		f.Close()
		return nil,errors.New("standby directory is not private and owned")
	}
	if err=unix.Flock(fd,unix.LOCK_EX|unix.LOCK_NB);err!=nil {
		f.Close()
		return nil,errors.New("standby store is busy")
	}
	return f,nil
}

func readStandbyFile(dir *os.File,name string) ([]byte,error) {
	return readStandbyFileLimit(dir,name,maxStandbyRecord)
}

func readStandbyFileLimit(dir *os.File,name string,limit int) ([]byte,error) {
	fd,err:=unix.Openat(int(dir.Fd()),name,unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC,0)
	if err!=nil {return nil,err}
	f:=os.NewFile(uintptr(fd),name)
	defer f.Close()
	var st unix.Stat_t
	if err=unix.Fstat(fd,&st);err!=nil || st.Mode&unix.S_IFMT!=unix.S_IFREG || st.Mode&07777!=0600 || st.Uid!=uint32(os.Geteuid()) || st.Nlink!=1 || st.Size<=0 || st.Size>int64(limit) {
		return nil,errors.New("unsafe standby record")
	}
	b,err:=io.ReadAll(io.LimitReader(f,int64(limit)+1))
	if err!=nil || len(b)>limit || int64(len(b))!=st.Size {
		return nil,errors.New("invalid standby record size")
	}
	return b,nil
}

func loadStandbyRecord(dir *os.File,name string,pins standbyPins,controller ed25519.PublicKey,identity *age.X25519Identity,standby ed25519.PublicKey) (*standbyRecord,*StandbyCheckpoint,error) {
	raw,err:=readStandbyFile(dir,name)
	if err!=nil {return nil,nil,err}
	var r standbyRecord
	if !standbyCanonical(raw,&r) || r.Version!=1 || r.Pins!=pins {
		return nil,nil,errors.New("standby record or pin mismatch")
	}
	if r.Sequence==0 {
		if name!=standbyStateName || r.Previous!="" || r.Digest!="" || r.Wire!=nil || r.ACK!=nil {
			return nil,nil,errors.New("invalid empty standby record")
		}
		return &r,nil,nil
	}
	cp,err:=OpenStandbyCheckpoint(r.Wire,controller,identity,r.Sequence,r.Previous)
	if err!=nil || cp.Digest!=r.Digest || VerifyStandbyACK(r.ACK,controller,identity.Recipient(),standby,r.Sequence,r.Previous,r.Digest)!=nil {
		return nil,nil,errors.New("standby record verification failed")
	}
	return &r,cp,nil
}

// Publish a fully fsynced record with no-replace. A crash before publication
// can leave only an unreferenced private temporary file, never an ACK.
func publishStandbyRecord(dir *os.File,name string,r *standbyRecord) error {
	raw,err:=json.Marshal(r)
	if err!=nil {return errors.New("invalid standby record encoding")}
	return publishStandbyRaw(dir,name,raw,false)
}

// replace is allowed only after the caller verified the current record under
// its exclusive state lock. All initial publication uses no-replace.
func publishStandbyRaw(dir *os.File,name string,raw []byte,replace bool) error {
	if len(raw)==0 || len(raw)>maxStandbyRecord {return errors.New("invalid standby record encoding")}
	var id [16]byte
	if _,err:=rand.Read(id[:]);err!=nil {return err}
	tmp:=standbyTempPrefix+hex.EncodeToString(id[:])
	d:=int(dir.Fd())
	fd,err:=unix.Openat(d,tmp,unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC,0600)
	if err!=nil {return err}
	f:=os.NewFile(uintptr(fd),tmp)
	defer unix.Unlinkat(d,tmp,0)
	if err=f.Chmod(0600);err==nil {
		var n int
		n,err=f.Write(raw)
		if err==nil && n!=len(raw) {err=io.ErrShortWrite}
	}
	if err==nil {err=f.Sync()}
	closeErr:=f.Close()
	if err!=nil {return err}
	if closeErr!=nil {return closeErr}
	flags:=uint(unix.RENAME_NOREPLACE)
	if replace {flags=0}
	if err=unix.Renameat2(d,tmp,d,name,flags);err!=nil {return err}
	return dir.Sync()
}

func standbyOrphan(name string) bool {
	s,ok:=strings.CutPrefix(name,standbyTempPrefix)
	if !ok || len(s)!=32 {return false}
	raw,err:=hex.DecodeString(s)
	return err==nil && hex.EncodeToString(raw)==s
}

// InitStandbyStore is explicit, never invoked by receive/recovery. The
// directory must already be private. A missing or lost initialized store
// must not be reinitialized by the transport or automatic recovery.
func InitStandbyStore(dir string,controller ed25519.PublicKey,identity *age.X25519Identity,standby ed25519.PublicKey) error {
	if identity==nil {return errors.New("missing standby identity")}
	pins,err:=makeStandbyPins(controller,identity.Recipient(),standby)
	if err!=nil {return err}
	f,err:=lockStandbyStore(dir)
	if err!=nil {return err}
	defer f.Close()
	if err=requireUnsealedStandby(f);err!=nil{return err}
	if _,err=readStandbyFile(f,standbyPendingName);!errors.Is(err,unix.ENOENT) {
		return errors.New("standby pending recovery required")
	}
	if _,_,err=loadStandbyRecord(f,standbyStateName,pins,controller,identity,standby);err==nil {
		return f.Sync()
	} else if !errors.Is(err,unix.ENOENT) {return err}
	names,err:=f.Readdirnames(-1)
	if err!=nil {return err}
	for _,name:=range names {
		// An orphan from a pre-publication crash is never read/adopted.
		if !standbyOrphan(name) {return errors.New("standby directory has foreign state")}
	}
	return publishStandbyRecord(f,standbyStateName,&standbyRecord{Version:1,Pins:pins})
}

// AcceptStandbyCheckpoint commits a verified successor durably before
// returning its ACK. Exact retries (including randomized re-encryption of
// the same signed body) return the same ACK; older/forked/gapped input fails.
// A published pending record is independently verified and resumed only for
// the same checkpoint. The highwater and encrypted ledger move together.
func AcceptStandbyCheckpoint(dir string,wire []byte,controller ed25519.PublicKey,identity *age.X25519Identity,ackKey ed25519.PrivateKey,sequence uint64,previous string) ([]byte,error) {
	if identity==nil || len(ackKey)!=ed25519.PrivateKeySize {return nil,errors.New("missing standby identity or ACK key")}
	standby:=ackKey.Public().(ed25519.PublicKey)
	pins,err:=makeStandbyPins(controller,identity.Recipient(),standby)
	if err!=nil {return nil,err}
	f,err:=lockStandbyStore(dir)
	if err!=nil {return nil,err}
	defer f.Close()
	if err=requireUnsealedStandby(f);err!=nil{return nil,err}
	current,_,err:=loadStandbyRecord(f,standbyStateName,pins,controller,identity,standby)
	if err!=nil {return nil,err}
	pending,_,err:=loadStandbyRecord(f,standbyPendingName,pins,controller,identity,standby)
	if err!=nil && !errors.Is(err,unix.ENOENT) {return nil,err}
	cp,err:=OpenStandbyCheckpoint(wire,controller,identity,sequence,previous)
	if err!=nil {return nil,err}
	if sequence==current.Sequence && previous==current.Previous && cp.Digest==current.Digest && pending==nil {
		if err=f.Sync();err!=nil {return nil,err}
		if err=writeStandbyDaily(f,current,ackKey,time.Now());err!=nil{return nil,err}
		return current.ACK,nil
	}
	if current.Sequence==^uint64(0) || sequence!=current.Sequence+1 || previous!=current.Digest {
		return nil,errors.New("standby highwater conflict")
	}
	if pending!=nil {
		if pending.Sequence!=sequence || pending.Previous!=previous || pending.Digest!=cp.Digest {
			return nil,errors.New("different standby checkpoint pending")
		}
		// Also retry a directory fsync that may have failed after publish.
		if err=f.Sync();err!=nil {return nil,err}
	} else {
		ack,err:=sealStandbyACK(pins,ackKey,sequence,previous,cp.Digest)
		if err!=nil {return nil,err}
		pending=&standbyRecord{Version:1,Pins:pins,Sequence:sequence,Previous:previous,Digest:cp.Digest,Wire:wire,ACK:ack}
		if err=publishStandbyRecord(f,standbyPendingName,pending);err!=nil {return nil,err}
	}
	// The existing state has been verified under the exclusive directory
	// lock. Replace only this known current record, never foreign state.
	d:=int(f.Fd())
	if err=unix.Renameat(d,standbyPendingName,d,standbyStateName);err!=nil {return nil,err}
	if err=f.Sync();err!=nil {return nil,err}
	if err=writeStandbyDaily(f,pending,ackKey,time.Now());err!=nil{return nil,err}
	return pending.ACK,nil
}

// ReadStandbyStore returns an authenticated in-memory view for inspection,
// not an operational import. A pending/unverified store fails closed.
func ReadStandbyStore(dir string,controller ed25519.PublicKey,identity *age.X25519Identity,standby ed25519.PublicKey) (*StandbyCheckpoint,[]byte,error) {
	if identity==nil {return nil,nil,errors.New("missing standby identity")}
	pins,err:=makeStandbyPins(controller,identity.Recipient(),standby)
	if err!=nil {return nil,nil,err}
	f,err:=lockStandbyStore(dir)
	if err!=nil {return nil,nil,err}
	defer f.Close()
	if _,err=readStandbyFile(f,standbyPendingName);!errors.Is(err,unix.ENOENT) {
		return nil,nil,errors.New("standby pending recovery required")
	}
	r,cp,err:=loadStandbyRecord(f,standbyStateName,pins,controller,identity,standby)
	if err!=nil {return nil,nil,err}
	if cp==nil {return nil,nil,errors.New("no committed standby checkpoint")}
	if err=f.Sync();err!=nil {return nil,nil,err}
	return cp,r.ACK,nil
}
