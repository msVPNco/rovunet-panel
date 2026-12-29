//go:build linux

package cmd

import (
 "crypto/ed25519"
 "encoding/base64"
 "errors"
 "fmt"
 "path/filepath"
 "time"

 "filippo.io/age"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "github.com/spf13/cobra"
)

// The caller holds nodeRoot/write.lock through the entire dispatch, including
// the durable fence publication and every old readiness/grant side effect.
func executeSharedNodeAgent(dir,node string,old ed25519.PublicKey,key ed25519.PrivateKey,raw []byte,adapter sharedquota.Adapter,ready func()error,now time.Time)([]byte,error){
 if sharedquota.IsNodeFenceRequest(raw){return sharedquota.FenceNode(dir,raw,old,node,key,now)}
 if sharedquota.IsNodePrepareRequest(raw){return sharedquota.PrepareNodeSuccessor(dir,raw,old,node,key,now)}
 if sharedquota.IsNodeActivationRequest(raw){return sharedquota.ActivateNodeSuccessor(dir,raw,old,node,key,now)}
 if sharedquota.IsNodeEpochReadyRequest(raw){return sharedquota.NodeSuccessorReadiness(dir,raw,old,node,key,ready,now)}
 if sharedquota.IsNodeEpochGrantRequest(raw){return sharedquota.ExecuteNodeSuccessorGrant(dir,raw,old,node,key,fileJournal{dir},adapter,now)}
 if e:=sharedquota.RequireNodeUnfenced(dir);e!=nil{return nil,e}
 if q,e:=sharedquota.VerifyReadyRequest(raw,old,node,now);e==nil{return sharedquota.ReadyReply(q,key,ready)}
 q,e:=sharedquota.VerifyRequest(raw,old,node,now);if e!=nil{return nil,e}
 r,e:=sharedquota.Execute(fileJournal{dir},adapter,q,now);if e!=nil{return nil,e}
 return sharedquota.Sign(r,key)
}

// Owner-local explicit public-key ceremony. No remote trust-on-first-use,
// no replacement of the pin, no grant, and no new manager activation.
func newNodeStandbyPinPreviewCommand()*cobra.Command{
 var confirm,recipient,ack string
 c:=&cobra.Command{Use:"standby-node-pin-preview",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="pin-without-promotion"{return errors.New("independent standby public pins must be verified locally first")}
  ageRecipient,e:=age.ParseX25519Recipient(recipient);if e!=nil||ageRecipient.String()!=recipient{return errors.New("invalid canonical standby age recipient")}
  standby,e:=base64.StdEncoding.DecodeString(ack);if e!=nil||len(standby)!=ed25519.PublicKeySize||base64.StdEncoding.EncodeToString(standby)!=ack{return errors.New("invalid standby ACK public key")}
  unlock,e:=lockDirectoryContext(c.Context(),nodeRoot);if e!=nil{return e};defer unlock()
  cfg,e:=config.Load();if e!=nil{return e}
  old,e:=privateRead(filepath.Join(nodeRoot,"controller.pub"),ed25519.PublicKeySize);if e!=nil||len(old)!=ed25519.PublicKeySize{return errors.New("existing node controller pin unavailable")}
  nodeKey,e:=readSeed(filepath.Join(nodeRoot,"node.key"));if e!=nil{return e}
  if string(nodeKey.Public().(ed25519.PublicKey))==string(standby){return errors.New("standby ACK identity must differ from node identity")}
  if e=sharedquota.PinNodeStandby(nodeRoot,ed25519.PublicKey(old),cfg.ServerID,ageRecipient,ed25519.PublicKey(standby));e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Independent standby trust pinned. Node authority and active grants are unchanged.")
  return nil
 }}
 c.Flags().StringVar(&confirm,"confirm","","Explicitly accept pin without promotion")
 c.Flags().StringVar(&recipient,"age-recipient","","Independently verified age public recipient")
 c.Flags().StringVar(&ack,"ack-public-key","","Independently verified Ed25519 ACK public key (Base64)")
 return c
}

// Separate owner-local independent replica pin; never provision a new
// controller key from a network request or enable ordinary grant operations.
func newNodeSuccessorPinPreviewCommand()*cobra.Command{
 var confirm,recipient,ack string
 c:=&cobra.Command{Use:"standby-node-successor-pin-preview",Hidden:true,Args:cobra.NoArgs,RunE:func(c *cobra.Command,_ []string)error{
  if confirm!="pin-certified-successor-replica"{return errors.New("independent successor replica public pins must be verified locally first")}
  ageRecipient,e:=age.ParseX25519Recipient(recipient);if e!=nil||ageRecipient.String()!=recipient{return errors.New("invalid canonical successor age recipient")}
  standby,e:=base64.StdEncoding.DecodeString(ack);if e!=nil||len(standby)!=ed25519.PublicKeySize||base64.StdEncoding.EncodeToString(standby)!=ack{return errors.New("invalid successor ACK public key")}
  unlock,e:=lockDirectoryContext(c.Context(),nodeRoot);if e!=nil{return e};defer unlock()
  cfg,e:=config.Load();if e!=nil{return e}
  old,e:=privateRead(filepath.Join(nodeRoot,"controller.pub"),ed25519.PublicKeySize);if e!=nil||len(old)!=ed25519.PublicKeySize{return errors.New("existing node controller pin unavailable")}
  nodeKey,e:=readSeed(filepath.Join(nodeRoot,"node.key"));if e!=nil{return e}
  if e=sharedquota.PinNodeSuccessorReplica(nodeRoot,ed25519.PublicKey(old),cfg.ServerID,nodeKey.Public().(ed25519.PublicKey),ageRecipient,ed25519.PublicKey(standby),time.Now());e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Independent successor replica trust pinned. Ordinary node operations remain fenced.")
  return nil
 }}
 c.Flags().StringVar(&confirm,"confirm","","Explicitly accept independently verified successor replica pin")
 c.Flags().StringVar(&recipient,"age-recipient","","Independently verified age public recipient")
 c.Flags().StringVar(&ack,"ack-public-key","","Independently verified Ed25519 ACK public key (Base64)")
 return c
}
