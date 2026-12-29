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
	"regexp"
	"strconv"

	"filippo.io/age"
	"github.com/msVPNco/rovunet-panel/internal/sharedquota"
	"golang.org/x/crypto/ssh"
)

const managerStandbyProfileName="standby-primary.required"
const managerStandbyPurpose="rovunet/coordinator-standby-primary-profile/v1"
const managerStandbyTransportKey="standby-transport.key"
const managerStandbySetupName="standby-primary.setup"
const managerStandbySetupReadyName="standby-primary.setup-ready"

type managerStandbyProfile struct{
	Version int `json:"version"`
	Purpose string `json:"purpose"`
	Controller string `json:"controller"`
	Recipient string `json:"recipient"`
	Standby []byte `json:"standby_ack_key"`
	Address string `json:"ssh_address"`
	User string `json:"ssh_user"`
	HostKey []byte `json:"ssh_host_key"`
	TransportKey []byte `json:"ssh_transport_key"`
}

// Any durable marker is evidence of HA intent. A partial installation,
// missing counterpart or unsafe file is never interpreted as legacy mode.
// Removing all markers/rolling back the entire filesystem as root is
// outside this local guard; activation/fencing still require separate proof.
func managerPrimaryStandbyPresence(dir string)(bool,error){
	present:=false
	for _,name:=range []string{managerStandbySetupName,managerStandbySetupReadyName,managerStandbyProfileName,sharedquota.PrimaryStandbyDirectoryName,managerStandbyTransportKey,sharedquota.PrimaryStandbyFreezeName,sharedquota.PrimaryStandbyHandoverProposalName,sharedquota.PrimaryStandbyHandoverReceiptName}{
		if _,err:=os.Lstat(filepath.Join(dir,name));err==nil{present=true}else if !os.IsNotExist(err){return false,err}
	}
	return present,nil
}

func managerStandbyPresence(dir string)(bool,error){
 on,e:=managerSuccessorPresence(dir);if e!=nil||on{return on,e}
 return managerPrimaryStandbyPresence(dir)
}

func requireNoManagerStandby(dir string)error{
	on,err:=managerStandbyPresence(dir)
	if err!=nil{return err}
	if on{return errors.New("operation not supported while standby authority is staged or enabled")}
	return nil
}

// The canonical receiver-only host must enter the signed candidate ceremony,
// not create a fresh unrelated manager through the ordinary init CLI. Test
// or explicitly separate manager directories retain their existing policy.
// A missing/corrupt receiver's contents are not grounds for assuming absence.
func requireOrdinaryCoordinatorInit(dir string)error{
 if e:=requireNoManagerStandby(dir);e!=nil{return e}
 if dir==managerRoot{
  for _,path:=range []string{sharedquota.StandbyReceiverDirectory,sharedquota.SuccessorGenesisReceiverDirectory}{
   if _,e:=os.Lstat(path);!os.IsNotExist(e){return errors.New("local standby receiver exists; ordinary coordinator init unavailable")}
  }
 }
 return nil
}

var managerStandbyUser=regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// A signed private profile binds the exact pinned endpoint and separate SSH
// authentication key. No runtime fallback to unreplicated writes is allowed.
// A staged owner-local setup must not be used until its initial head is durable.
func loadManagerReplica(dir string,key ed25519.PrivateKey)(*sharedquota.PrimaryReplica,error){
	successor,err:=managerSuccessorPresence(dir);if err!=nil{return nil,err};if successor{return nil,errors.New("successor cannot use primary replica")}
	on,err:=managerPrimaryStandbyPresence(dir)
	if err!=nil||!on{return nil,err}
	journal:=filepath.Join(dir,sharedquota.PrimaryStandbyDirectoryName)
	st,err:=os.Lstat(journal)
	if err!=nil||!st.IsDir()||st.Mode().Perm()!=0700{return nil,errors.New("standby primary journal missing or unsafe")}
	if err=secureDirectory(journal);err!=nil{return nil,err}
	raw,err:=identityPrivateRead(filepath.Join(dir,managerStandbyProfileName))
	if err!=nil||len(raw)>16<<10||len(key)!=ed25519.PrivateKeySize{return nil,errors.New("standby primary profile unavailable")}
	pub:=key.Public().(ed25519.PublicKey)
	var profile managerStandbyProfile
	if sharedquota.Verify(raw,pub,&profile)!=nil||profile.Version!=1||profile.Purpose!=managerStandbyPurpose||profile.Controller!=sharedquota.BindingID(pub){
		return nil,errors.New("invalid signed standby primary profile")
	}
	canonical,err:=sharedquota.Sign(profile,key)
	if err!=nil||!bytes.Equal(canonical,raw){return nil,errors.New("noncanonical standby primary profile")}
	private,err:=identityPrivateRead(filepath.Join(dir,managerStandbyTransportKey))
	if err!=nil{return nil,errors.New("dedicated standby SSH identity unavailable")}
	if err=checkPrimarySetupSeal(dir,raw);err!=nil{return nil,err}
	return primaryReplicaFromProfile(profile,key,private)
}
func primaryReplicaFromProfile(profile managerStandbyProfile,key ed25519.PrivateKey,private []byte)(*sharedquota.PrimaryReplica,error){
	if len(key)!=ed25519.PrivateKeySize{return nil,errors.New("invalid coordinator identity")}
	pub:=key.Public().(ed25519.PublicKey)
	if profile.Version!=1||profile.Purpose!=managerStandbyPurpose||profile.Controller!=sharedquota.BindingID(pub){return nil,errors.New("invalid standby profile")}
	recipient,err:=age.ParseX25519Recipient(profile.Recipient)
	if err!=nil||recipient.String()!=profile.Recipient||len(profile.Standby)!=ed25519.PublicKeySize||bytes.Equal(pub,profile.Standby){
		return nil,errors.New("invalid standby application identity pins")
	}
	host,port,err:=net.SplitHostPort(profile.Address)
	n,portErr:=strconv.Atoi(port)
	if err!=nil||portErr!=nil||n<1||n>65535||host==""||(!hostSyntax.MatchString(host)&&net.ParseIP(host)==nil)||!managerStandbyUser.MatchString(profile.User){
		return nil,errors.New("invalid standby SSH endpoint")
	}
	hostKey,err:=ssh.ParsePublicKey(profile.HostKey)
	if err!=nil||hostKey.Type()!=ssh.KeyAlgoED25519||!bytes.Equal(hostKey.Marshal(),profile.HostKey){return nil,errors.New("invalid standby SSH host pin")}
	signer,err:=ssh.ParsePrivateKey(private)
	if err!=nil||signer.PublicKey().Type()!=ssh.KeyAlgoED25519||!bytes.Equal(signer.PublicKey().Marshal(),profile.TransportKey){
		return nil,errors.New("dedicated standby SSH key pin mismatch")
	}
	controllerSSH,err:=ssh.NewPublicKey(pub)
	if err!=nil{return nil,err}
	ackSSH,err:=ssh.NewPublicKey(ed25519.PublicKey(profile.Standby))
	if err!=nil{return nil,err}
	for _,other:=range []ssh.PublicKey{hostKey,controllerSSH,ackSSH}{
		if bytes.Equal(signer.PublicKey().Marshal(),other.Marshal()){return nil,errors.New("standby SSH key must be independent")}
	}
	peer:=sharedquota.StandbySSHPeer{Address:profile.Address,User:profile.User,HostKey:hostKey,Signer:signer}
	return &sharedquota.PrimaryReplica{Controller:key,Recipient:recipient,Standby:ed25519.PublicKey(profile.Standby),
		Deliver:func(ctx context.Context,seq uint64,prev,digest string,wire []byte)([]byte,error){
			return sharedquota.SendStandbyCheckpoint(ctx,peer,pub,recipient,ed25519.PublicKey(profile.Standby),seq,prev,digest,wire)
		},DeliverHandover:func(ctx context.Context,proposal []byte)([]byte,error){return sharedquota.SendStandbyHandover(ctx,peer,proposal)}},nil
}

// Existing legacy partitions refer to machine-local SQLite and cannot be
// served/promoted as an HA ledger. Keep that separate lifecycle fail-closed.
func validateManagerStandbyLedger(dir string,l *sharedquota.Ledger)error{
	if l==nil{return errors.New("standby ledger unavailable")}
	for _,a:=range l.Accounts{if a.Legacy!=nil{return errors.New("legacy shared authority is not supported in standby mode")}}
	if _,err:=os.Lstat(filepath.Join(dir,legacyCutoverFilename));!os.IsNotExist(err){
		return errors.New("legacy cutover state must be resolved before standby use")
	}
	return nil
}

// Mutating callers hold the existing manager write.lock for this recovery
// and every subsequent save/remote side effect. Never plan from an
// unresolved transaction. Read-only callers only use the committed gate.
func loadManagerForMutation(ctx context.Context,dir string)(*sharedquota.Ledger,ed25519.PrivateKey,error){
 successor,err:=loadManagerSuccessor(dir);if err!=nil{return nil,nil,err}
 if successor!=nil{return successor.start(ctx,dir)}
	key,err:=readSeed(filepath.Join(dir,"manager.key"))
	if err!=nil{return nil,nil,err}
	p,err:=loadManagerReplica(dir,key)
	if err!=nil{return nil,nil,err}
	if p==nil{return loadManagerRaw(dir)}
	raw,_,err:=loadManagerRaw(dir)
	if err!=nil{return nil,nil,err}
	if err=validateManagerStandbyLedger(dir,raw);err!=nil{return nil,nil,err}
	if err=p.Recover(ctx,dir);err!=nil{return nil,nil,err}
	l,err:=p.ReadCommitted(dir)
	if err!=nil{return nil,nil,err}
	if err=validateManagerStandbyLedger(dir,l);err!=nil{return nil,nil,err}
	return l,key,nil
}
