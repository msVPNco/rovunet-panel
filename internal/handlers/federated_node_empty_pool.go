package handlers

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "syscall"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/quota"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "golang.org/x/sys/unix"
)

// PrepareEmptyFederationPool is a bootstrap-only operation for an explicitly
// dedicated, configured node, before any user or grant is issued. The caller
// serializes it with node-init and permits creation only before agent state
// exists. A valid existing store is reused; missing or damaged published state
// is never repaired by resetting the ledger.
func PrepareEmptyFederationPool(ctx context.Context,cfg *config.Config,mayCreate bool)error{
 if cfg==nil{return errors.New("missing dedicated node configuration")}
 path:=cfg.Path()
 expectedServer:=cfg.ServerID
 return withPublicationLock(func()error{
  if e:=cfg.RefreshIfChanged();e!=nil{return e}
  return cfg.WithCurrentFile(func()error{
   if cfg.ServerID!=expectedServer||!federation.ID(cfg.ServerID)||cfg.RecoverySealed||cfg.RecoverySealOperation!=""||len(cfg.Users)!=0||len(cfg.Archived)!=0{
    return errors.New("empty pool initialization requires a fresh dedicated node without accounts or recovery history")
   }
   for _,suffix:=range []string{".carry.pending",".finite-upgrade",".new-periods",".accounting"}{
    if _,e:=os.Lstat(path+suffix);!os.IsNotExist(e){return errors.New("existing account or recovery state must not be reinitialized")}
   }
   var native *config.TunnelConfig
   for i:=range cfg.Tunnels{
    t:=&cfg.Tunnels[i]
    if t.Enabled&&t.VLESS!=nil{
     if native!=nil{return errors.New("exactly one native quota listener required")}
     native=t
    }
   }
   fronted:=false
   if native!=nil{
    for _,t:=range cfg.Tunnels{
     if t.Enabled&&t.Tag==native.VLESS.Front&&t.Transport==config.TransportNaive&&t.Naive!=nil{fronted=true}
    }
   }
   if !fronted{return errors.New("enabled native TLS-fronted quota listener required")}
   binding:=config.CanonicalFederationPool(path,cfg.ServerID)
   if native.VLESS.FederationPool!=nil{
    if *native.VLESS.FederationPool!=binding{return errors.New("dedicated native pool binding drift")}
    // The configuration itself is also a durable receipt.
    mayCreate=false
   }
   return ensureEmptyFederationStore(ctx,binding.Directory,cfg.ServerID,binding.Store,mayCreate)
  })
 })
}

// Stage the complete *sealed* empty store in the same private lineage and
// publish its parent in one no-replace rename. A crash before publication
// cannot expose a partial database at the canonical pool path.
func ensureEmptyFederationStore(ctx context.Context,dir,server,id string,mayCreate bool)error{
 root:=filepath.Dir(dir)
 if _,e:=os.Lstat(root);e==nil{
  s,e:=quota.Open(ctx,dir,server,id)
  if e!=nil{return errors.New("published finite pool unavailable; recover existing state")}
  return s.Close()
 }else if !os.IsNotExist(e){return e}
 if !mayCreate{return errors.New("finite pool missing after previous initialization or agent enrollment; recover existing state")}
 parent:=filepath.Dir(root)
 // Check all existing ancestors before any staging write. The production
 // parent is created by the private federation-state lock; never follow
 // a symlink or create a missing/untrusted directory chain.
 for p:=parent;;p=filepath.Dir(p){
  st,e:=os.Lstat(p);if e!=nil{return e}
  own,ok:=st.Sys().(*syscall.Stat_t)
  if !ok||!st.IsDir()||(own.Uid!=0&&own.Uid!=uint32(os.Geteuid()))||
   st.Mode().Perm()&0022!=0&&!(own.Uid==0&&st.Mode()&os.ModeSticky!=0){
   return errors.New("unsafe finite-pool ancestor")
  }
  if filepath.Dir(p)==p{break}
 }
 stage,e:=os.MkdirTemp(parent,".federation-pool-");if e!=nil{return e}
 defer os.RemoveAll(stage)
 db:=filepath.Join(stage,filepath.Base(dir))
 s,e:=quota.Create(ctx,db,server,id);if e!=nil{return e}
 e=s.FinishBootstrap(db)
 closeErr:=s.Close()
 if e!=nil{return e};if closeErr!=nil{return closeErr}
 if e=safefile.SyncDir(stage);e!=nil{return e}
 if e=ctx.Err();e!=nil{return e}
 if e=unix.Renameat2(unix.AT_FDCWD,stage,unix.AT_FDCWD,root,unix.RENAME_NOREPLACE);e!=nil{return e}
 if e=safefile.SyncDir(parent);e!=nil{return e}
 // Reopen using the canonical store identity after publication.
 s,e=quota.Open(ctx,dir,server,id);if e!=nil{return e}
 return s.Close()
}

// BindEmptyFederationNative makes the existing sealed pool an explicit input
// to the generated native systemd unit. No user is needed to select strict
// mode. Save is a CAS, so a concurrent account/config change is not lost.
func BindEmptyFederationNative(ctx context.Context,cfg *config.Config,mayCreate bool)error{
 if e:=PrepareEmptyFederationPool(ctx,cfg,mayCreate);e!=nil{return e}
 b:=config.CanonicalFederationPool(cfg.Path(),cfg.ServerID)
 for i:=range cfg.Tunnels{
  t:=&cfg.Tunnels[i]
  if !t.Enabled||t.VLESS==nil{continue}
  if t.VLESS.FederationPool!=nil{
   if *t.VLESS.FederationPool!=b{return errors.New("dedicated native pool binding drift")}
   return cfg.VerifyCurrentSnapshot()
  }
  t.VLESS.FederationPool=&b
  return cfg.Save()
 }
 return errors.New("required native quota listener missing")
}
