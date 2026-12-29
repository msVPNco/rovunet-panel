//go:build linux

package cmd

import (
 "context"
 "crypto/ed25519"
 "encoding/base64"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
)

func newStandbyStatusCommand(dir *string)*cobra.Command{
 return &cobra.Command{Use:"standby-status",Short:"Inspect authenticated standby checkpoint metadata",Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  on,e:=managerStandbyPresence(*dir);if e!=nil{return e}
  if !on{fmt.Fprintln(c.OutOrStdout(),"Standby is not configured.");return nil}
  successor,e:=loadManagerSuccessor(*dir);if e!=nil{return e}
  if successor!=nil{
   cp,x:=successor.journal.ReadOperational(successor.dir);if x!=nil{return errors.New("successor publication unavailable or recovery required")}
   if x=successor.validate(*dir,cp.Ledger);x!=nil{return x}
   fmt.Fprintln(c.OutOrStdout(),"Role: successor (epoch 1)")
   fmt.Fprintln(c.OutOrStdout(),"Last verified ACK sequence:",cp.Sequence)
   fmt.Fprintln(c.OutOrStdout(),"Checkpoint digest:",cp.Digest)
   fmt.Fprintln(c.OutOrStdout(),"Certified planned handover only; remote liveness is not established by this read.")
   return nil
  }
  key,e:=readSeed(filepath.Join(*dir,"manager.key"));if e!=nil{return e}
  p,e:=loadManagerReplica(*dir,key);if e!=nil{return e};if p==nil{return errors.New("standby profile unavailable")}
  pos,e:=p.Position(*dir);if e!=nil{return errors.New("standby checkpoint unavailable or recovery required")}
  role:="primary";if pos.Frozen{role="frozen primary (no promotion authorized)"}
  fmt.Fprintln(c.OutOrStdout(),"Role:",role)
  fmt.Fprintln(c.OutOrStdout(),"Last verified ACK sequence:",pos.Sequence)
  fmt.Fprintln(c.OutOrStdout(),"Checkpoint digest:",pos.Digest)
  fmt.Fprintln(c.OutOrStdout(),"Local commit file time (advisory UTC):",pos.LocalCommitTime.Format(time.RFC3339))
  fmt.Fprintln(c.OutOrStdout(),"Handover proposal retained:",pos.HandoverPrepared,"; terminal seal verified:",pos.HandoverSealed)
  fmt.Fprintln(c.OutOrStdout(),"Local committed checkpoint only; remote liveness and fencing are not established.")
  return nil
 }}
}

// Hidden until a safe end-to-end handover and provisioning are available.
// Never provides a promotion or a thaw command.
func newStandbyFreezePreviewCommand(dir *string)*cobra.Command{
 var confirm string
 c:=&cobra.Command{Use:"standby-freeze-preview",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="freeze-without-promotion"{return errors.New("preview freezes the primary; no promotion or thaw is available")}
  if e:=freezeManagerPreview(c.Context(),*dir);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Local primary durably frozen. This is NOT a fence against failed/reverted hosts and does NOT authorize promotion.")
  return nil
 }}
 c.Flags().StringVar(&confirm,"confirm","","Explicitly accept freeze without promotion")
 return c
}

func freezeManagerPreview(ctx context.Context,dir string)error{
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return e};defer unlock()
 key,e:=readSeed(filepath.Join(dir,"manager.key"));if e!=nil{return e}
 p,e:=loadManagerReplica(dir,key);if e!=nil{return e};if p==nil{return errors.New("standby is not configured")}
 l,_,e:=loadManagerRaw(dir);if e!=nil{return e}
 if e=validateManagerStandbyLedger(dir,l);e!=nil{return e}
 // A retained freeze marker is validated only by Freeze; never recover
 // a pending mutation or remove the marker after a local stop.
 if _,e=os.Lstat(filepath.Join(dir,sharedquota.PrimaryStandbyFreezeName));os.IsNotExist(e){
  if e=p.Recover(ctx,dir);e!=nil{return e}
 }else if e!=nil{return e}
 return p.Freeze(ctx,dir)
}

// Hidden: prepare and seal a planned handover without enabling the successor.
// The successor public key must have been generated independently. This
// command never accepts a private key, changes pins or promotes a manager.
func newStandbyHandoverPreviewCommand(dir *string)*cobra.Command{
 var confirm,successor string
 c:=&cobra.Command{Use:"standby-handover-preview",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="seal-without-promotion"{return errors.New("preview seals replication permanently; promotion unavailable")}
  pub,e:=base64.StdEncoding.DecodeString(successor);if e!=nil||len(pub)!=ed25519.PublicKeySize||base64.StdEncoding.EncodeToString(pub)!=successor{return errors.New("independent successor public key required")}
  if e=handoverManagerPreview(c.Context(),*dir,ed25519.PublicKey(pub));e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Exact checkpoint and terminal standby seal verified; successor not activated.")
  return nil
 }}
 c.Flags().StringVar(&confirm,"confirm","","Explicitly accept seal without promotion")
 c.Flags().StringVar(&successor,"successor-public-key","","Independent successor Ed25519 public key (Base64)")
 return c
}

func handoverManagerPreview(ctx context.Context,dir string,successor ed25519.PublicKey)error{
 unlock,e:=lockDirectoryContext(ctx,dir);if e!=nil{return e};defer unlock()
 key,e:=readSeed(filepath.Join(dir,"manager.key"));if e!=nil{return e}
 p,e:=loadManagerReplica(dir,key);if e!=nil{return e};if p==nil{return errors.New("standby not configured")}
 l,_,e:=loadManagerRaw(dir);if e!=nil{return e}
 if e=validateManagerStandbyLedger(dir,l);e!=nil{return e}
 _,e=p.Handover(ctx,dir,successor)
 return e
}
