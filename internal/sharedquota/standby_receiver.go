//go:build linux

package sharedquota

import (
	"crypto/ed25519"
	"errors"
	"io"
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
	controller,err:=readStandbyFileLimit(lock,"controller.pub",ed25519.PublicKeySize)
	if err!=nil || len(controller)!=ed25519.PublicKeySize {return errors.New("standby controller pin unavailable")}
	raw,err:=readStandbyFileLimit(lock,"age.key",256)
	if err!=nil {return errors.New("standby recipient identity unavailable")}
	identity,err:=age.ParseX25519Identity(strings.TrimSpace(string(raw)))
	if err!=nil {return errors.New("standby recipient identity invalid")}
	seed,err:=readStandbyFileLimit(lock,"ack.key",ed25519.SeedSize)
	if err!=nil || len(seed)!=ed25519.SeedSize {return errors.New("standby ACK identity unavailable")}
	return ReceiveStandbyCheckpoint(r,w,filepath.Join(dir,"store"),ed25519.PublicKey(controller),identity,ed25519.NewKeyFromSeed(seed))
}
