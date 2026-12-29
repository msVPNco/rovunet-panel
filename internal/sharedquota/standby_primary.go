//go:build linux

package sharedquota

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

const PrimaryStandbyDirectoryName = "standby-primary"
const PrimaryStandbyFreezeName = "standby-primary.frozen"
const primaryHeadName = "head.json"
const primaryPendingName = "transaction.json"
const primaryACKName = "ack.json"
const primaryHeadPurpose = "rovunet/standby-primary-head/v1"
const primaryPendingPurpose = "rovunet/standby-primary-transaction/v1"

// StandbyDelivery is one exact sealed transfer. It is not authority to
// mutate the local ledger. On any error the proposed sequence is retained.
type StandbyDelivery func(context.Context,uint64,string,string,[]byte)([]byte,error)

// PrimaryReplica is a transactional journal primitive. The caller must hold
// the existing coordinator write lock for recovery, reading the current ledger,
// planning the mutation and Commit. It must not perform an external mutation
// or report success before Commit returns. No CLI enables HA at this stage.
type PrimaryReplica struct {
	Controller ed25519.PrivateKey
	Recipient *age.X25519Recipient
	Standby ed25519.PublicKey
	Deliver StandbyDelivery
	DeliverHandover func(context.Context,[]byte)([]byte,error)
}

type primaryHeadBody struct {
	Version int `json:"version"`
	Purpose string `json:"purpose"`
	Pins standbyPins `json:"pins"`
	Sequence uint64 `json:"sequence"`
	Previous string `json:"previous"`
	Digest string `json:"digest"`
	LedgerSHA string `json:"ledger_sha256"`
}

type primaryHeadRecord struct {
	Body []byte `json:"body"`
	Signature []byte `json:"signature"`
	ACK []byte `json:"ack"`
}

type primaryPendingBody struct {
	Version int `json:"version"`
	Purpose string `json:"purpose"`
	Pins standbyPins `json:"pins"`
	Sequence uint64 `json:"sequence"`
	Previous string `json:"previous"`
	Digest string `json:"digest"`
	Before string `json:"before_sha256"`
	After string `json:"after_sha256"`
	WireSHA string `json:"wire_sha256"`
}

type primaryPendingRecord struct {
	Body []byte `json:"body"`
	Signature []byte `json:"signature"`
	// Like ledger.json, this candidate contains private account metadata.
	// It stays only on the primary in its private directory. Only Wire is sent.
	Ledger json.RawMessage `json:"ledger"`
	Wire []byte `json:"wire"`
}

type primaryAccess struct {
	manager,journal *os.File
	pins standbyPins
	pub ed25519.PublicKey
	localSHA string
	localLedger *Ledger
}

func (a *primaryAccess) close(){a.journal.Close();a.manager.Close()}

// The journal must exist explicitly. Neither recovery nor commit recreates
// it when it is lost. Paths and file operations are descriptor-relative;
// both directories are private, under a trusted local parent.
func (p PrimaryReplica) open(dir string)(*primaryAccess,error){
	if len(p.Controller)!=ed25519.PrivateKeySize || !filepath.IsAbs(dir) || filepath.Clean(dir)!=dir {
		return nil,errors.New("invalid primary standby identity or directory")
	}
	pub:=p.Controller.Public().(ed25519.PublicKey)
	pins,err:=makeStandbyPins(pub,p.Recipient,p.Standby)
	if err!=nil{return nil,err}
	resolved,err:=filepath.EvalSymlinks(dir)
	if err!=nil || resolved!=dir{return nil,errors.New("primary state directory is unavailable or symlinked")}
	manager,err:=lockStandbyStore(dir)
	if err!=nil{return nil,err}
	journal,err:=lockStandbyStore(filepath.Join(dir,PrimaryStandbyDirectoryName))
	if err!=nil{manager.Close();return nil,err}
	a:=&primaryAccess{manager:manager,journal:journal,pins:pins,pub:pub}
	raw,err:=readStandbyFileLimit(manager,"ledger.json",MaxState)
	var ledger Ledger
	if err!=nil || !standbyCanonical(raw,&ledger) || ledger.Controller!=BindingID(pub) || ledger.Validate()!=nil {
		a.close();return nil,errors.New("invalid primary ledger")
	}
	a.localSHA=standbyDigest(raw)
	a.localLedger=&ledger
	return a,nil
}

func primaryJSON(v any)([]byte,error){
	raw,err:=json.Marshal(v)
	if err!=nil || len(raw)>maxStandbyRecord{return nil,errors.New("invalid primary transaction size")}
	return raw,nil
}

func (p PrimaryReplica) writeHead(a *primaryAccess,h primaryHeadBody,ack []byte,replace bool) error {
	body,err:=json.Marshal(h)
	if err!=nil{return err}
	raw,err:=primaryJSON(primaryHeadRecord{Body:body,Signature:ed25519.Sign(p.Controller,body),ACK:ack})
	if err!=nil{return err}
	return publishStandbyRaw(a.journal,primaryHeadName,raw,replace)
}

func (p PrimaryReplica) readHead(a *primaryAccess)(primaryHeadBody,[]byte,error){
	var h primaryHeadBody
	raw,err:=readStandbyFileLimit(a.journal,primaryHeadName,16384)
	if err!=nil{return h,nil,err}
	var record primaryHeadRecord
	if !standbyCanonical(raw,&record) || !standbyCanonical(record.Body,&h) || !ed25519.Verify(a.pub,record.Body,record.Signature) ||
		h.Version!=1 || h.Purpose!=primaryHeadPurpose || h.Pins!=a.pins || !standbyPosition(2,h.LedgerSHA){
		return h,nil,errors.New("invalid primary standby highwater")
	}
	if h.Sequence==0 {
		if h.Previous!="" || h.Digest!="" || record.ACK!=nil{return h,nil,errors.New("invalid initial primary highwater")}
	} else if err=VerifyStandbyACK(record.ACK,a.pub,p.Recipient,p.Standby,h.Sequence,h.Previous,h.Digest);err!=nil{
		return h,nil,errors.New("unverified primary standby highwater ACK")
	}
	return h,record.ACK,nil
}

func (p PrimaryReplica) readPending(a *primaryAccess)(*primaryPendingRecord,primaryPendingBody,error){
	var b primaryPendingBody
	raw,err:=readStandbyFile(a.journal,primaryPendingName)
	if errors.Is(err,unix.ENOENT){return nil,b,nil}
	if err!=nil{return nil,b,err}
	var r primaryPendingRecord
	var l Ledger
	if !standbyCanonical(raw,&r) || !standbyCanonical(r.Body,&b) || !ed25519.Verify(a.pub,r.Body,r.Signature) ||
		b.Version!=1 || b.Purpose!=primaryPendingPurpose || b.Pins!=a.pins ||
		!standbyPosition(b.Sequence,b.Previous) || !standbyPosition(2,b.Digest) ||
		!standbyPosition(2,b.Before) || b.After!=standbyDigest(r.Ledger) ||
		len(r.Ledger)>MaxState || len(r.Wire)==0 || len(r.Wire)>maxStandbyWire || b.WireSHA!=standbyDigest(r.Wire) ||
		!standbyCanonical(r.Ledger,&l) || l.Controller!=BindingID(a.pub) || l.Validate()!=nil {
		return nil,b,errors.New("invalid primary standby transaction")
	}
	// Recompute the same canonical signed checkpoint body from the local
	// candidate, so a valid remote ACK cannot authorize different local bytes.
	if !p.matchesCandidate(b,r.Ledger,l.Controller) {
		return nil,b,errors.New("primary candidate and checkpoint mismatch")
	}
	return &r,b,nil
}

func (p PrimaryReplica) matchesCandidate(b primaryPendingBody,ledger []byte,controller string)bool{
	checkpoint,err:=json.Marshal(standbyBody{Version:1,Purpose:standbyPurpose,Controller:controller,
		Recipient:p.Recipient.String(),Sequence:b.Sequence,Previous:b.Previous,LedgerSHA256:b.After,Ledger:ledger})
	return err==nil && standbyDigest(checkpoint)==b.Digest
}

func primaryReadACK(a *primaryAccess)([]byte,error){
	ack,err:=readStandbyFileLimit(a.journal,primaryACKName,4096)
	if errors.Is(err,unix.ENOENT){return nil,nil}
	return ack,err
}

// Init records the current canonical ledger as sequence zero, but not a
// replicated checkpoint. The first Commit (even an unchanged ledger) must
// establish sequence one before any HA-managed side effect. Existing state
// is never reset; pending recovery must be explicit.
func (p PrimaryReplica) Init(dir string)error{
	a,err:=p.open(dir)
	if err!=nil{return err}
	defer a.close()
	if err=primaryRequireUnfrozen(a);err!=nil{return err}
	if err=a.manager.Sync();err!=nil{return err}
	if r,_,err:=p.readPending(a);err!=nil || r!=nil{return errors.New("primary standby recovery required")}
	if ack,err:=primaryReadACK(a);err!=nil || ack!=nil{return errors.New("primary standby ACK recovery required")}
	h,_,err:=p.readHead(a)
	if err==nil {
		if h.LedgerSHA!=a.localSHA{return errors.New("primary ledger differs from standby highwater")}
		return a.journal.Sync()
	}
	if !errors.Is(err,unix.ENOENT){return err}
	names,err:=a.journal.Readdirnames(-1)
	if err!=nil{return err}
	for _,name:=range names{if !standbyOrphan(name){return errors.New("primary standby journal has foreign state")}}
	return p.writeHead(a,primaryHeadBody{Version:1,Purpose:primaryHeadPurpose,Pins:a.pins,LedgerSHA:a.localSHA},nil,false)
}

func (p PrimaryReplica) stage(a *primaryAccess,h primaryHeadBody,next *Ledger)(*primaryPendingRecord,primaryPendingBody,error){
	var b primaryPendingBody
	if next==nil || next.Validate()!=nil || next.Controller!=BindingID(a.pub) || h.LedgerSHA!=a.localSHA || h.Sequence==^uint64(0) {
		return nil,b,errors.New("primary standby candidate or highwater conflict")
	}
	ledger,err:=json.Marshal(next)
	if err!=nil || len(ledger)>MaxState{return nil,b,errors.New("invalid primary candidate size")}
	wire,digest,err:=SealStandbyCheckpoint(next,p.Controller,p.Recipient,h.Sequence+1,h.Digest)
	if err!=nil{return nil,b,err}
	b=primaryPendingBody{Version:1,Purpose:primaryPendingPurpose,Pins:a.pins,Sequence:h.Sequence+1,Previous:h.Digest,Digest:digest,
		Before:a.localSHA,After:standbyDigest(ledger),WireSHA:standbyDigest(wire)}
	if !p.matchesCandidate(b,ledger,next.Controller){return nil,b,errors.New("primary candidate changed during seal")}
	body,err:=json.Marshal(b)
	if err!=nil{return nil,b,err}
	r:=&primaryPendingRecord{Body:body,Signature:ed25519.Sign(p.Controller,body),Ledger:ledger,Wire:wire}
	raw,err:=primaryJSON(r)
	if err!=nil{return nil,b,err}
	if err=publishStandbyRaw(a.journal,primaryPendingName,raw,false);err!=nil{return nil,b,err}
	return r,b,nil
}

func primaryCleanup(a *primaryAccess)error{
	fd:=int(a.journal.Fd())
	// Head has the verified ACK. Delete the auxiliary ACK first, fsync,
	// then the transaction, so no recovery can see an orphan ACK only.
	if err:=unix.Unlinkat(fd,primaryACKName,0);err!=nil && !errors.Is(err,unix.ENOENT){return err}
	if err:=a.journal.Sync();err!=nil{return err}
	if err:=unix.Unlinkat(fd,primaryPendingName,0);err!=nil{return err}
	return a.journal.Sync()
}

func (p PrimaryReplica) resume(ctx context.Context,a *primaryAccess,h primaryHeadBody,headACK []byte,r *primaryPendingRecord,b primaryPendingBody)error{
	ack,err:=primaryReadACK(a)
	if err!=nil{return err}
	verify:=func(raw []byte)error{return VerifyStandbyACK(raw,a.pub,p.Recipient,p.Standby,b.Sequence,b.Previous,b.Digest)}
	// Interrupted cleanup after durable highwater publication. Do not send,
	// change the ledger, or accept a different transaction.
	if h.Sequence==b.Sequence {
		if h.Digest!=b.Digest || h.Previous!=b.Previous || h.LedgerSHA!=b.After || a.localSHA!=b.After ||
			(ack!=nil && !bytes.Equal(ack,headACK)) {
			return errors.New("primary committed transaction mismatch")
		}
		if err=a.manager.Sync();err!=nil{return err}
		if err=a.journal.Sync();err!=nil{return err}
		return primaryCleanup(a)
	}
	if h.Sequence==^uint64(0) || b.Sequence!=h.Sequence+1 || b.Previous!=h.Digest || b.Before!=h.LedgerSHA ||
		(a.localSHA!=b.Before && a.localSHA!=b.After) {
		return errors.New("primary standby transaction CAS conflict")
	}
	if ack==nil {
		// If different candidate bytes are already visible without a durable
		// ACK, a writer bypassed the contract; do not silently legitimize it.
		if a.localSHA!=b.Before{return errors.New("primary publication has no durable standby ACK")}
		if p.Deliver==nil || ctx.Err()!=nil{return errors.New("standby delivery unavailable; transaction retained")}
		// A previous pending rename might have returned an fsync error.
		// Confirm journal durability again before any remote delivery.
		if err=a.journal.Sync();err!=nil{return err}
		ack,err=p.Deliver(ctx,b.Sequence,b.Previous,b.Digest,r.Wire)
		if err!=nil || verify(ack)!=nil{return errors.New("standby durable ACK unavailable; transaction retained")}
		if err=publishStandbyRaw(a.journal,primaryACKName,ack,false);err!=nil{return err}
	} else {
		if verify(ack)!=nil{return errors.New("invalid durable primary standby ACK")}
		if err=a.journal.Sync();err!=nil{return err}
	}
	// The acknowledged candidate and the existing before/after hash were
	// checked while holding the primary coordinator's write lock.
	if a.localSHA!=b.After {
		if err=publishStandbyRaw(a.manager,"ledger.json",r.Ledger,true);err!=nil{return err}
	} else if err=a.manager.Sync();err!=nil{return err}
	newHead:=primaryHeadBody{Version:1,Purpose:primaryHeadPurpose,Pins:a.pins,Sequence:b.Sequence,Previous:b.Previous,Digest:b.Digest,LedgerSHA:b.After}
	if err=p.writeHead(a,newHead,ack,true);err!=nil{return err}
	return primaryCleanup(a)
}

// Recover completes the exact retained transaction, never plans a fresh
// mutation. If it returns an error the caller must remain fail-closed.
// The operational ledger must be reloaded after recovery before making plans.
func (p PrimaryReplica) Recover(ctx context.Context,dir string)error{
	a,err:=p.open(dir)
	if err!=nil{return err}
	defer a.close()
	if err=primaryRequireUnfrozen(a);err!=nil{return err}
	h,headACK,err:=p.readHead(a)
	if err!=nil{return err}
	r,b,err:=p.readPending(a)
	if err!=nil{return err}
	if r==nil{
		ack,err:=primaryReadACK(a)
		if err!=nil || ack!=nil || h.LedgerSHA!=a.localSHA{return errors.New("primary standby highwater mismatch or orphan ACK")}
		return a.journal.Sync()
	}
	return p.resume(ctx,a,h,headACK,r,b)
}

// Commit stages an immutable ledger candidate and returns success only
// after exact signed ACK, local publication and durable highwater. It cannot
// replace a pending transaction; recovery must be called first.
func (p PrimaryReplica) Commit(ctx context.Context,dir string,before,next *Ledger)error{
	a,err:=p.open(dir)
	if err!=nil{return err}
	defer a.close()
	if err=primaryRequireUnfrozen(a);err!=nil{return err}
	if err=ctx.Err();err!=nil{return err}
	// The planning caller supplies the exact old immutable ledger it read
	// under the coordinator lock; stale plans cannot replace newer state.
	if before==nil || before.Validate()!=nil{return errors.New("invalid primary prior ledger")}
	expected,err:=json.Marshal(before)
	if err!=nil || len(expected)>MaxState || standbyDigest(expected)!=a.localSHA{return errors.New("stale primary mutation plan")}
	h,headACK,err:=p.readHead(a)
	if err!=nil{return err}
	if r,_,err:=p.readPending(a);err!=nil || r!=nil{return errors.New("primary standby recovery required before another mutation")}
	if ack,err:=primaryReadACK(a);err!=nil || ack!=nil{return errors.New("primary standby ACK recovery required")}
	r,b,err:=p.stage(a,h,next)
	if err!=nil{return err}
	return p.resume(ctx,a,h,headACK,r,b)
}

// PrimaryStandbyPosition is deliberately metadata only, not a fencing token.
// The commitment is authenticated by both pinned parties.
type PrimaryStandbyPosition struct {
 Sequence uint64
 Digest string
 Frozen bool
 LocalCommitTime time.Time
 HandoverPrepared bool
 HandoverSealed bool
}
const primaryFreezePurpose = "rovunet/coordinator-standby-planned-freeze/v1"
type primaryFreezeBody struct{
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Pins standbyPins `json:"pins"`
 Sequence uint64 `json:"sequence"`
 Digest string `json:"digest"`
 LedgerSHA string `json:"ledger_sha256"`
}

func primaryRequireUnfrozen(a *primaryAccess)error{
 var st unix.Stat_t
 for _,name:=range []string{PrimaryStandbyFreezeName,PrimaryStandbyHandoverProposalName,PrimaryStandbyHandoverReceiptName}{
  if err:=unix.Fstatat(int(a.manager.Fd()),name,&st,unix.AT_SYMLINK_NOFOLLOW);!errors.Is(err,unix.ENOENT){
   return errors.New("primary is frozen or handover marker unavailable")
  }
 }
 return nil
}
func (p PrimaryReplica) committedHead(a *primaryAccess)(primaryHeadBody,error){
 h,_,err:=p.readHead(a)
 if err!=nil{return h,err}
 if h.Sequence==0||h.LedgerSHA!=a.localSHA{return h,errors.New("primary standby has no matching committed checkpoint")}
 for _,name:=range []string{primaryPendingName,primaryACKName}{
  var st unix.Stat_t
  if err=unix.Fstatat(int(a.journal.Fd()),name,&st,unix.AT_SYMLINK_NOFOLLOW);!errors.Is(err,unix.ENOENT){
   return h,errors.New("primary standby transaction recovery required")
  }
 }
 return h,nil
}
func primaryFrozen(a *primaryAccess,h primaryHeadBody)(bool,error){
 raw,err:=readStandbyFileLimit(a.manager,PrimaryStandbyFreezeName,16384)
 if errors.Is(err,unix.ENOENT){return false,nil}
 if err!=nil{return true,err}
 var env standbyEnvelope
 expected,err:=json.Marshal(primaryFreezeBody{Version:1,Purpose:primaryFreezePurpose,Pins:a.pins,Sequence:h.Sequence,Digest:h.Digest,LedgerSHA:h.LedgerSHA})
 if err!=nil||!standbyCanonical(raw,&env)||!bytes.Equal(env.Body,expected)||!ed25519.Verify(a.pub,env.Body,env.Signature){
  return true,errors.New("invalid or stale planned freeze marker")
 }
 return true,nil
}

// ReadCommitted gates live publication. A frozen primary is not a live reader.
func (p PrimaryReplica) ReadCommitted(dir string)(*Ledger,error){
 a,err:=p.open(dir);if err!=nil{return nil,err};defer a.close()
 if err=primaryRequireUnfrozen(a);err!=nil{return nil,err}
 if _,err=p.committedHead(a);err!=nil{return nil,err}
 return a.localLedger,nil
}

// Position verifies both the exact ACK and the optional durable freeze marker.
// It does not expose credentials or grant authority.
func (p PrimaryReplica) Position(dir string)(PrimaryStandbyPosition,error){
 a,err:=p.open(dir);if err!=nil{return PrimaryStandbyPosition{},err};defer a.close()
 h,err:=p.committedHead(a);if err!=nil{return PrimaryStandbyPosition{},err}
 frozen,err:=primaryFrozen(a,h);if err!=nil{return PrimaryStandbyPosition{},err}
 prepared,sealed,err:=p.handoverPosition(a,h);if err!=nil{return PrimaryStandbyPosition{},err}
 var st unix.Stat_t
 if err=unix.Fstatat(int(a.journal.Fd()),primaryHeadName,&st,unix.AT_SYMLINK_NOFOLLOW);err!=nil{return PrimaryStandbyPosition{},err}
 return PrimaryStandbyPosition{Sequence:h.Sequence,Digest:h.Digest,Frozen:frozen,HandoverPrepared:prepared,HandoverSealed:sealed,LocalCommitTime:time.Unix(st.Mtim.Sec,st.Mtim.Nsec).UTC()},nil
}

// Freeze performs a final synchronous checkpoint and publishes an irreversible
// local stop marker under the caller's manager write.lock. It is not proof of
// old-host destruction, provider fencing or transfer of the signing key.
func (p PrimaryReplica) Freeze(ctx context.Context,dir string)error{
 a,err:=p.open(dir);if err!=nil{return err};defer a.close()
 h,err:=p.committedHead(a);if err!=nil{return err}
 frozen,err:=primaryFrozen(a,h);if err!=nil{return err}
 if frozen{return a.manager.Sync()}
 if err=primaryRequireUnfrozen(a);err!=nil{return err}
 if err=ctx.Err();err!=nil{return err}
 // Publish an exact new checkpoint before writing the stop marker. If
 // delivery fails, the pending transaction remains; no freeze success.
 _,ack,err:=p.readHead(a);if err!=nil{return err}
 r,b,err:=p.stage(a,h,a.localLedger);if err!=nil{return err}
 if err=p.resume(ctx,a,h,ack,r,b);err!=nil{return err}
 h,err=p.committedHead(a);if err!=nil{return err}
 body,err:=json.Marshal(primaryFreezeBody{Version:1,Purpose:primaryFreezePurpose,Pins:a.pins,Sequence:h.Sequence,Digest:h.Digest,LedgerSHA:h.LedgerSHA});if err!=nil{return err}
 raw,err:=json.Marshal(standbyEnvelope{Body:body,Signature:ed25519.Sign(p.Controller,body)});if err!=nil{return err}
 return publishStandbyRaw(a.manager,PrimaryStandbyFreezeName,raw,false)
}
