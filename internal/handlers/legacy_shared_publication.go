package handlers

import (
 "errors"
 "os"
 "path/filepath"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
 "github.com/msVPNco/rovunet-panel/internal/transport"
)

// RetireLegacyStaticResources is an internal forward-only publication step.
// The caller must persist all four exact old digests and revision floor in
// its private cutover journal BEFORE invoking it. The live account stays
// held until the later runtime and ledger handoff finishes. The four paths
// disappear in ONE generation swap; trust and all other tokens are retained.
// An interrupted retry accepts only all four unchanged or all four absent.
func RetireLegacyStaticResources(cfg *config.Config,account,operation string,expected [4]string)error{
 return withPublicationLock(func()error{
  if e:=cfg.RefreshIfChanged();e!=nil{return e}
  if !config.LegacyPartitionMatches(cfg,account,operation)||cfg.SharedSubscriptionFront==""||cfg.ValidateSubscriptionTokens()!=nil{return config.ErrLegacyPartitionPending}
  if _,e:=config.LegacyAuthorityDigest(cfg,account,operation);e!=nil{return e}
  for _,p:=range []string{journalPath(),cfg.Path()+".carry.pending"}{if _,e:=os.Lstat(p);!os.IsNotExist(e){return errors.New("other subscription operation pending")}}
  token:=""
  for _,u:=range cfg.Users{if u.AccountID==account{token=u.SubToken;break}}
  if !tokenOK(token){return errors.New("invalid old subscription token")}
  old,e:=treeDigest(publicDir());if e!=nil{return e}
  stage,e:=os.MkdirTemp(transport.SubscriptionDir,".shared-legacy-");if e!=nil{return e};defer os.RemoveAll(stage)
  next:=filepath.Join(stage,"next")
  if e=copyGeneration(publicDir(),next);e!=nil{return e}
  present:=0
  for i,suffix:=range aliasSuffixes[:4]{
   if len(expected[i])!=64{return errors.New("missing old resource digest")}
   p:=filepath.Join(next,token+suffix)
   raw,e:=os.ReadFile(p)
   if os.IsNotExist(e){continue}
   if e!=nil||digest(raw)!=expected[i]{return errors.New("old subscription resource changed")}
   present++
   if e=os.Remove(p);e!=nil{return e}
  }
  if present!=0&&present!=4{return errors.New("partial static authority; manual recovery required")}
  if e=safefile.SyncDir(next);e!=nil{return e}
  if e=safefile.SyncDir(stage);e!=nil{return e}
  hash,e:=treeDigest(next);if e!=nil{return e}
  return cfg.WithCurrentFile(func()error{return swapTo(publicDir(),next,old,hash)})
 })
}
