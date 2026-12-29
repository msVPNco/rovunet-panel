package config

import (
 "encoding/json"
 "errors"
 "os"
 "syscall"
)

// This separate, nonblocking operation lease serializes ordinary Caddy
// create/sync (including systemctl) with future shared-front activation.
// It is NOT the config writer lock. In particular ExecStartPre may read and
// publish static subscriptions while the operation lease is held.
var ErrSharedFrontBusy = errors.New("shared subscription front operation already running; retry after it finishes")

func LockSharedFrontOperation(path string)(func(),error){
 if e:=sharedFrontSafeParent(path);e!=nil{return nil,e}
 f,e:=os.OpenFile(path+".shared-front.operation.lock",os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0600)
 if e!=nil{return nil,errors.New("shared front operation lock unavailable")}
 st,e:=f.Stat();if e!=nil{f.Close();return nil,e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0600{
  f.Close();return nil,errors.New("unsafe shared front operation lock")
 }
 if e=syscall.Flock(int(f.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);e!=nil{
  f.Close()
  if errors.Is(e,syscall.EWOULDBLOCK){return nil,ErrSharedFrontBusy}
  return nil,e
 }
 // Do not unlink the lock: every process must lock the same inode.
 return func(){_ = syscall.Flock(int(f.Fd()),syscall.LOCK_UN);_ = f.Close()},nil
}

// BeginSharedFrontWriter is for ordinary generator operations, not recovery.
// It checks the persisted snapshot under its writer lock and rejects pending
// publication, including after process death. Caller holds the returned lease
// through candidate validation, filesystem publication and service action.
func (c *Config) BeginSharedFrontWriter()(func(),error){
 path:=c.Path()
 release,e:=LockSharedFrontOperation(path);if e!=nil{return nil,e}
 e=c.WithCurrentFile(func()error{
  if LegacyPartitionPending(path){return ErrLegacyPartitionPending}
  if SharedFrontPublicationPending(path){return ErrSharedFrontPending}
  raw,e:=os.ReadFile(path);if e!=nil{return e}
  var persisted struct{ SharedSubscriptionFront string `json:"shared_subscription_front"` }
  if json.Unmarshal(raw,&persisted)!=nil||persisted.SharedSubscriptionFront!=c.SharedSubscriptionFront{return ErrConcurrentChange}
  return nil
 })
 if e!=nil{release();return nil,e}
 return release,nil
}
