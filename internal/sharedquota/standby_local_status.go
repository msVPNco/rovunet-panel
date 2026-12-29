//go:build linux

package sharedquota

import (
 "bytes"
 "crypto/ed25519"
 "errors"
 "os"
 "path/filepath"
 "time"

 "golang.org/x/sys/unix"
)

// ReplicaLocalStatus deliberately carries no ledger, pins or credentials.
// Sequence and local file time are not evidence of remote liveness or authority.
type ReplicaLocalStatus struct {
 Sequence uint64 `json:"sequence"`
 CommitUnix int64 `json:"commit_unix"`
}

func replicaStatusAt(f *os.File,name string,sequence uint64)(ReplicaLocalStatus,error){
 var st unix.Stat_t
 if e:=unix.Fstatat(int(f.Fd()),name,&st,unix.AT_SYMLINK_NOFOLLOW);e!=nil{return ReplicaLocalStatus{},e}
 if e:=f.Sync();e!=nil{return ReplicaLocalStatus{},e}
 if sequence==0{return ReplicaLocalStatus{},nil}
 return ReplicaLocalStatus{Sequence:sequence,CommitUnix:time.Unix(st.Mtim.Sec,st.Mtim.Nsec).Unix()},nil
}

// InspectLocalReplica verifies the receiver's own provision seal and
// checkpoint/ACK while holding the same receiver and store locks as receive.
// Neither pending state nor a missing highwater is described as synchronized.
func InspectLocalReplica(dir string,genesis bool)(ReplicaLocalStatus,error){
 zero:=ReplicaLocalStatus{}
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir{return zero,errors.New("invalid replica directory")}
 resolved,e:=filepath.EvalSymlinks(dir);if e!=nil||resolved!=dir{return zero,errors.New("unsafe replica directory")}
 f,e:=lockStandbyStore(dir);if e!=nil{return zero,e};defer f.Close()
 if genesis{
  d,id,key,e:=readGenesisIdentity(f);if e!=nil{return zero,e}
  b,e:=readGenesisBinding(f,d,id,key);if e!=nil{return zero,e}
  marker,e:=readStandbyFileLimit(f,genesisAcceptedName,4096);if e!=nil{return zero,e}
  store,e:=lockStandbyStore(filepath.Join(dir,"store"));if e!=nil{return zero,e};defer store.Close()
  head,e:=readSuccessorEpochLocked(store,b.Proof,ed25519.PublicKey(d.Old.Controller),b.Certificate,id,key.Public().(ed25519.PublicKey))
  if e!=nil||!bytes.Equal(marker,head.epoch.genesisACK){return zero,errors.New("genesis highwater not verified")}
  return replicaStatusAt(store,successorGenesisName,head.checkpoint.Sequence)
 }
 controller,id,key,e:=readStandbyReceiverIdentity(f);if e!=nil{return zero,e}
 if _,e=readStandbyFileLimit(f,receiverDraftName,4096);!errors.Is(e,unix.ENOENT){return zero,errors.New("receiver setup incomplete")}
 if _,e=receiverProvisionReady(f,controller,id,key);e!=nil{return zero,e}
 pub:=key.Public().(ed25519.PublicKey)
 pins,e:=makeStandbyPins(controller,id.Recipient(),pub);if e!=nil{return zero,e}
 store,e:=lockStandbyStore(filepath.Join(dir,"store"));if e!=nil{return zero,e};defer store.Close()
 if _,e=readStandbyFile(store,standbyPendingName);!errors.Is(e,unix.ENOENT){return zero,errors.New("receiver recovery required")}
 r,_,e:=loadStandbyRecord(store,standbyStateName,pins,controller,id,pub);if e!=nil{return zero,e}
 return replicaStatusAt(store,standbyStateName,r.Sequence)
}
