//go:build linux

package cmd

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "errors"
 "net"
 "os"
 "path/filepath"
 "strconv"
 "strings"
 "time"

 "filippo.io/age"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "golang.org/x/crypto/ssh"
)

const managerSuccessorProfileName="standby-successor.required"
const managerSuccessorPurpose="rovunet/coordinator-standby-successor-profile/v1"
const managerSuccessorKey="successor.key"
const managerSuccessorTransportKey="successor-replica.key"
const managerSuccessorJournalName="successor-epoch"
const managerSuccessorNodePrefix="successor-node-"

type successorPeerPin struct {
 Address string `json:"address"`
 User string `json:"user"`
 HostKey []byte `json:"host_key"`
 TransportKey []byte `json:"transport_key"`
}
type managerSuccessorProfile struct {
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Old []byte `json:"old_controller"`
 Proof sharedquota.HandoverProof `json:"proof"`
 Certificate []byte `json:"certificate"`
 GenesisDigest string `json:"genesis_digest"`
 GenesisACK []byte `json:"genesis_ack"`
 Recipient string `json:"recipient"`
 ACK []byte `json:"ack_public_key"`
 Replica successorPeerPin `json:"replica"`
 Nodes map[string]successorPeerPin `json:"nodes"`
 TransportSealed bool `json:"transport_sealed,omitempty"`
}
type managerSuccessorRuntime struct {
 journal sharedquota.SuccessorEpochJournal
 dir string
 nodes map[string]sharedquota.StandbySSHPeer
 replica sharedquota.StandbySSHPeer
}
func managerSuccessorPresence(dir string)(bool,error){
 entries,e:=os.ReadDir(dir);if os.IsNotExist(e){return false,nil};if e!=nil{return false,e}
 for _,entry:=range entries{
  name:=entry.Name()
  if name==managerSuccessorProfileName||name==managerSuccessorKey||name==managerSuccessorTransportKey||name==managerSuccessorTransportKey+candidatePeerSealSuffix||name==managerSuccessorJournalName||name==candidateCustodyName||name==candidateSealName||name==candidateCertName||name==candidateProofName||name==candidateOutboxName||name==candidateBootstrapName||strings.HasPrefix(name,managerSuccessorNodePrefix){return true,nil}
 }
 return false,nil
}
func readSuccessorPeer(dir,name string,p successorPeerPin)(sharedquota.StandbySSHPeer,error){
 var peer sharedquota.StandbySSHPeer
 host,port,e:=net.SplitHostPort(p.Address);n,x:=strconv.Atoi(port)
 if e!=nil||x!=nil||n<1||n>65535||host==""||(!hostSyntax.MatchString(host)&&net.ParseIP(host)==nil)||!managerStandbyUser.MatchString(p.User)||net.JoinHostPort(host,strconv.Itoa(n))!=p.Address{return peer,errors.New("invalid successor SSH endpoint")}
 hk,e:=ssh.ParsePublicKey(p.HostKey);if e!=nil||hk.Type()!=ssh.KeyAlgoED25519||!bytes.Equal(hk.Marshal(),p.HostKey){return peer,errors.New("invalid successor SSH host pin")}
 raw,e:=identityPrivateRead(filepath.Join(dir,name));if e!=nil{return peer,errors.New("successor dedicated SSH identity missing")}
 signer,e:=ssh.ParsePrivateKey(raw);if e!=nil||signer.PublicKey().Type()!=ssh.KeyAlgoED25519||!bytes.Equal(signer.PublicKey().Marshal(),p.TransportKey)||bytes.Equal(p.HostKey,p.TransportKey){return peer,errors.New("successor SSH key pin mismatch")}
 return sharedquota.StandbySSHPeer{Address:p.Address,User:p.User,HostKey:hk,Signer:signer},nil
}

// Local owner provisioning only. A successor directory never contains the
// old manager.key/ledger.json; restored node SSH paths are never used.
// Every peer has a separate durable key and pinned endpoint.
func loadManagerSuccessor(dir string)(*managerSuccessorRuntime,error){
 on,e:=managerSuccessorPresence(dir);if e!=nil||!on{return nil,e}
 if e=secureDirectory(dir);e!=nil{return nil,e}
 primary,e:=managerPrimaryStandbyPresence(dir);if e!=nil{return nil,e};if primary{return nil,errors.New("mixed primary and successor authority")}
 for _,name:=range []string{"manager.key","ledger.json"}{
  if _,e=os.Lstat(filepath.Join(dir,name));!os.IsNotExist(e){return nil,errors.New("legacy manager state in successor directory")}
 }
 key,e:=readSeed(filepath.Join(dir,managerSuccessorKey));if e!=nil{return nil,e}
 raw,e:=privateRead(filepath.Join(dir,managerSuccessorProfileName),sharedquota.MaxWire);if e!=nil{return nil,e}
 var p managerSuccessorProfile
 pub:=key.Public().(ed25519.PublicKey)
 if sharedquota.Verify(raw,pub,&p)!=nil||p.Version!=1||p.Purpose!=managerSuccessorPurpose||len(p.Old)!=ed25519.PublicKeySize||len(p.ACK)!=ed25519.PublicKeySize||len(p.Nodes)>1024{return nil,errors.New("invalid signed successor profile")}
 canonical,e:=sharedquota.Sign(p,key);if e!=nil||!bytes.Equal(raw,canonical){return nil,errors.New("noncanonical successor profile")}
 recipient,e:=age.ParseX25519Recipient(p.Recipient);if e!=nil||recipient.String()!=p.Recipient{return nil,errors.New("invalid successor recipient")}
 epoch,e:=sharedquota.NewSuccessorEpoch(p.Proof,ed25519.PublicKey(p.Old),p.Certificate,recipient,ed25519.PublicKey(p.ACK),p.GenesisDigest,p.GenesisACK);if e!=nil{return nil,e}
 peer,e:=readSuccessorPeer(dir,managerSuccessorTransportKey,p.Replica);if e!=nil{return nil,e}
 used:=map[string]bool{}
 for _,k:=range []ed25519.PublicKey{pub,ed25519.PublicKey(p.Old),ed25519.PublicKey(p.ACK)}{
  sk,x:=ssh.NewPublicKey(k);if x!=nil{return nil,x};used[string(sk.Marshal())]=true
 }
 take:=func(peer sharedquota.StandbySSHPeer)error{
  k:=string(peer.Signer.PublicKey().Marshal());if used[k]{return errors.New("successor transport identities must be independent")};used[k]=true;return nil
 }
 if e=take(peer);e!=nil{return nil,e}
 if p.TransportSealed{if e=verifyCandidatePeerSeal(dir,managerSuccessorTransportKey,peer.Signer.PublicKey(),key);e!=nil{return nil,e}}
 out:=&managerSuccessorRuntime{dir:filepath.Join(dir,managerSuccessorJournalName),nodes:map[string]sharedquota.StandbySSHPeer{},replica:peer}
 if st,x:=os.Lstat(out.dir);x!=nil||!st.IsDir()||st.Mode().Perm()!=0700{return nil,errors.New("successor journal missing or unsafe")}
 if e=secureDirectory(out.dir);e!=nil{return nil,e}
 out.journal=sharedquota.SuccessorEpochJournal{Epoch:epoch,Signer:key,Deliver:func(ctx context.Context,seq uint64,prev,digest,ledgerSHA string,wire []byte)([]byte,error){
  return epoch.SendCheckpoint(ctx,peer,seq,prev,digest,ledgerSHA,wire)
 }}
 for id,pin:=range p.Nodes{
  if !federation.ID(id)||pin.User!="root"{return nil,errors.New("invalid successor node custody identity")}
  nodePeer,x:=readSuccessorPeer(dir,managerSuccessorNodePrefix+id+".key",pin);if x!=nil{return nil,x}
  if x=take(nodePeer);x!=nil{return nil,x}
  if p.TransportSealed{if x=verifyCandidatePeerSeal(dir,managerSuccessorNodePrefix+id+".key",nodePeer.Signer.PublicKey(),key);x!=nil{return nil,x}}
  out.nodes[id]=nodePeer
 }
 if e=out.journal.CheckOperationalAuthority(out.dir);e!=nil{return nil,e}
 return out,nil
}
func (r *managerSuccessorRuntime) validate(dir string,l *sharedquota.Ledger)error{
 if e:=validateManagerStandbyLedger(dir,l);e!=nil{return e}
 if len(r.nodes)!=len(l.Nodes){return errors.New("successor custody roster mismatch")}
 // Reject using any application identity or pinned host key as a transport key.
 protected:=map[string]bool{string(r.replica.HostKey.Marshal()):true}
 for _,n:=range l.Nodes{
  p,ok:=r.nodes[n.ID]
  if !ok||p.Address!=net.JoinHostPort(n.Host,strconv.Itoa(n.Port)){return errors.New("successor node custody endpoint mismatch")}
  k,e:=ssh.NewPublicKey(ed25519.PublicKey(n.PublicKey));if e!=nil{return e}
  protected[string(k.Marshal())]=true
  protected[string(p.HostKey.Marshal())]=true
 }
 if protected[string(r.replica.Signer.PublicKey().Marshal())]{return errors.New("replica transport key is not independent")}
 for _,p:=range r.nodes{if protected[string(p.Signer.PublicKey().Marshal())]{return errors.New("node transport key is not independent")}}
 return nil
}
func (r *managerSuccessorRuntime) read(dir string)(*sharedquota.Ledger,ed25519.PrivateKey,error){
 cp,e:=r.journal.ReadOperational(r.dir);if e!=nil{return nil,nil,e}
 if e=r.validate(dir,cp.Ledger);e!=nil{return nil,nil,e}
 return cp.Ledger,r.journal.Signer,nil
}
func (r *managerSuccessorRuntime) start(ctx context.Context,dir string)(*sharedquota.Ledger,ed25519.PrivateKey,error){
 // Validate custody before attempting to advance any journal. Pending
 // recovery may lack a readable committed head; then recover only after
 // checking the signed local profile and durable all-node authority.
 if cp,e:=r.journal.ReadCommitted(r.dir);e==nil{if e=r.validate(dir,cp.Ledger);e!=nil{return nil,nil,e}}
 if e:=r.journal.StartOperational(ctx,r.dir,time.Now());e!=nil{return nil,nil,e}
 return r.read(dir)
}
type successorNodeTransport func(context.Context,sharedquota.StandbySSHPeer,[]byte)([]byte,error)
func (r *managerSuccessorRuntime) send(ctx context.Context,n sharedquota.Node,raw []byte,transport successorNodeTransport)([]byte,error){
 p,ok:=r.nodes[n.ID];if !ok||p.Address!=net.JoinHostPort(n.Host,strconv.Itoa(n.Port)){return nil,errors.New("successor node custody mismatch")}
 return transport(ctx,p,raw)
}
