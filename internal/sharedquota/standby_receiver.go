//go:build linux

package sharedquota

import (
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"golang.org/x/sys/unix"
	"path/filepath"
	"strings"

	"filippo.io/age"
)

const StandbyReceiverDirectory = "/var/lib/rovunet/standby-receiver"

// ReceiveStandbyFromDirectory loads only the already provisioned independent
// recipient and ACK identities. The controller private key and operational
// ledger are neither needed nor read. No missing files are generated.
func ReceiveStandbyFromDirectory(dir string,r io.Reader,w io.Writer) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir)!=dir {
		return errors.New("invalid standby receiver directory")
	}
	resolved,err:=filepath.EvalSymlinks(dir)
	if err!=nil || resolved!=dir {return errors.New("standby receiver directory is unavailable or symlinked")}
	lock,err:=lockStandbyStore(dir)
	if err!=nil {return errors.New("standby receiver identity unavailable")}
	defer lock.Close()
	controller,identity,ack,err:=readStandbyReceiverIdentity(lock)
	if err!=nil{return err}
	if _,err=readStandbyFileLimit(lock,receiverDraftName,4096);!errors.Is(err,unix.ENOENT){return errors.New("receiver setup is incomplete")}
	if _,err=receiverProvisionReady(lock,controller,identity,ack);err!=nil{
		// The previous root-only laboratory fixture is retained. Dedicated
		// non-root receivers must always have a valid setup seal.
		if !errors.Is(err,unix.ENOENT)||os.Geteuid()!=0{return errors.New("receiver setup seal unavailable")}
	}
	return ReceiveStandbyCheckpoint(r,w,filepath.Join(dir,"store"),controller,identity,ack)
}

func readStandbyReceiverIdentity(lock *os.File)(ed25519.PublicKey,*age.X25519Identity,ed25519.PrivateKey,error){
	controller,err:=readStandbyFileLimit(lock,"controller.pub",ed25519.PublicKeySize)
	if err!=nil || len(controller)!=ed25519.PublicKeySize {return nil,nil,nil,errors.New("standby controller pin unavailable")}
	raw,err:=readStandbyFileLimit(lock,"age.key",256)
	if err!=nil {return nil,nil,nil,errors.New("standby recipient identity unavailable")}
	identity,err:=age.ParseX25519Identity(strings.TrimSpace(string(raw)))
	if err!=nil {return nil,nil,nil,errors.New("standby recipient identity invalid")}
	seed,err:=readStandbyFileLimit(lock,"ack.key",ed25519.SeedSize)
	if err!=nil || len(seed)!=ed25519.SeedSize {return nil,nil,nil,errors.New("standby ACK identity unavailable")}
	return ed25519.PublicKey(controller),identity,ed25519.NewKeyFromSeed(seed),nil
}
