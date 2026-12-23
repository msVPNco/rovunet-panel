package config

import (
 "errors"
 "os"
 "path/filepath"
 "syscall"
)

// Shared maintenance leases allow existing panel actions to call children
// (e.g. upgrade -> post-update) and ordinary Caddy writers without nesting an
// exclusive lock. Activation/recovery takes the exclusive maintenance lease
// FIRST, then LockSharedFrontOperation, before preflight or any file mutation.
// Neither lease is the config writer lock. ExecStartPre must be exempt.
func LockSharedFrontMaintenance(path string,exclusive bool)(func(),error){
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path{return nil,errors.New("canonical config path required")}
 // The installed root panel uses a stable runtime lock outside the config
 // tree: uninstall/restore may remove that tree, but never this inode.
 // A fixture uses its own private directory instead.
 lockPath:=path+".shared-front.maintenance.lock"
 if path==DefaultConfigFile&&os.Geteuid()==0{
  dir:="/run/lock/rovunet-shared-front"
  if e:=os.Mkdir(dir,0700);e!=nil&&!os.IsExist(e){return nil,e}
  st,e:=os.Lstat(dir);if e!=nil{return nil,e}
  own,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||own.Uid!=0||!st.IsDir()||st.Mode().Perm()!=0700{return nil,errors.New("unsafe shared front runtime lock directory")}
  lockPath=filepath.Join(dir,"maintenance.lock")
 }else if _,e:=os.Lstat(filepath.Dir(path));os.IsNotExist(e)&&!exclusive{
  // An uninstalled non-production fixture has no active front to protect.
  return func(){},nil
 }
 if e:=sharedFrontSafeParent(lockPath);e!=nil{return nil,e}
 f,e:=os.OpenFile(lockPath,os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0600)
 if e!=nil{return nil,errors.New("shared front maintenance lock unavailable")}
 st,e:=f.Stat();if e!=nil{f.Close();return nil,e}
 own,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||own.Uid!=uint32(os.Geteuid())||own.Nlink!=1||!st.Mode().IsRegular()||st.Mode().Perm()!=0600{
  f.Close();return nil,errors.New("unsafe shared front maintenance lock")
 }
 mode:=syscall.LOCK_SH
 if exclusive{mode=syscall.LOCK_EX}
 if e=syscall.Flock(int(f.Fd()),mode|syscall.LOCK_NB);e!=nil{
  f.Close()
  if errors.Is(e,syscall.EWOULDBLOCK){return nil,ErrSharedFrontBusy}
  return nil,e
 }
 release:=func(){_ = syscall.Flock(int(f.Fd()),syscall.LOCK_UN);_ = f.Close()}
 if !exclusive&&LegacyPartitionPending(path){release();return nil,ErrLegacyPartitionPending}
 if !exclusive&&SharedFrontPublicationPending(path){release();return nil,ErrSharedFrontPending}
 return release,nil
}
