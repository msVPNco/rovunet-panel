package sharedquota

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"

	"filippo.io/age"
)

// Standby checkpoints are encrypted, signed ledger snapshots, not authority to
// allocate grants or promote a coordinator. The caller must persist the
// accepted sequence/digest atomically and enforce fencing separately.
const standbyPurpose = "rovunet/coordinator-standby-checkpoint/v1"
const maxStandbyWire = 2*MaxState + 1024*1024

type standbyBody struct {
	Version int `json:"version"`
	Purpose string `json:"purpose"`
	Controller string `json:"controller"`
	Recipient string `json:"recipient"`
	Sequence uint64 `json:"sequence"`
	Previous string `json:"previous"`
	LedgerSHA256 string `json:"ledger_sha256"`
	Ledger []byte `json:"ledger"`
}

type standbyEnvelope struct {
	Body []byte `json:"body"`
	Signature []byte `json:"signature"`
}

type StandbyCheckpoint struct {
	Sequence uint64
	Digest string
	Ledger *Ledger
}

func standbyDigest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func standbyPosition(sequence uint64, previous string) bool {
	if sequence == 1 { return previous == "" }
	if sequence < 2 || len(previous) != 64 { return false }
	raw, err := hex.DecodeString(previous)
	return err == nil && hex.EncodeToString(raw) == previous
}

func standbyCanonical(raw []byte, v any) bool {
	if Strict(raw,v) != nil { return false }
	canonical, err := json.Marshal(v)
	return err == nil && bytes.Equal(raw,canonical)
}

// SealStandbyCheckpoint requires an immutable ledger view (take the existing
// coordinator lock before capturing it). Only the designated recipient can
// decrypt it; the coordinator signing key is never part of the snapshot.
func SealStandbyCheckpoint(l *Ledger, key ed25519.PrivateKey, recipient *age.X25519Recipient, sequence uint64, previous string) ([]byte, string, error) {
	if l == nil || len(key) != ed25519.PrivateKeySize || recipient == nil || !standbyPosition(sequence,previous) || l.Validate() != nil || l.Controller != BindingID(key.Public().(ed25519.PublicKey)) {
		return nil,"",errors.New("invalid standby source or checkpoint position")
	}
	state, err := json.Marshal(l)
	if err != nil || len(state) > MaxState { return nil,"",errors.New("invalid standby ledger size") }
	body, err := json.Marshal(standbyBody{Version:1,Purpose:standbyPurpose,Controller:l.Controller,Recipient:recipient.String(),Sequence:sequence,Previous:previous,LedgerSHA256:standbyDigest(state),Ledger:state})
	if err != nil { return nil,"",err }
	raw, err := json.Marshal(standbyEnvelope{Body:body,Signature:ed25519.Sign(key,body)})
	if err != nil || len(raw)>maxStandbyWire { return nil,"",errors.New("standby envelope exceeds limit") }
	var out bytes.Buffer
	w, err := age.Encrypt(&out,recipient)
	if err != nil { return nil,"",err }
	if _, err = w.Write(raw); err != nil { _=w.Close();return nil,"",err }
	if err=w.Close();err!=nil || out.Len()>maxStandbyWire { return nil,"",errors.New("standby ciphertext exceeds limit or could not be finalized") }
	return out.Bytes(),standbyDigest(body),nil
}

// OpenStandbyCheckpoint verifies the pinned coordinator and recipient, exact
// next sequence and digest chain, bounded ciphertext/plaintext, and all ledger
// invariants. It does not update disk, serve a feed, import keys or grant quota.
func OpenStandbyCheckpoint(wire []byte, controller ed25519.PublicKey, identity *age.X25519Identity, sequence uint64, previous string) (*StandbyCheckpoint,error) {
	if len(wire)==0 || len(wire)>maxStandbyWire || len(controller)!=ed25519.PublicKeySize || identity==nil || !standbyPosition(sequence,previous) {
		return nil,errors.New("invalid standby input")
	}
	r,err:=age.Decrypt(bytes.NewReader(wire),identity)
	if err!=nil { return nil,errors.New("standby decryption failed") }
	raw,err:=io.ReadAll(io.LimitReader(r,int64(maxStandbyWire)+1))
	if err!=nil || len(raw)>maxStandbyWire { return nil,errors.New("invalid standby plaintext") }
	var env standbyEnvelope
	if !standbyCanonical(raw,&env) || !ed25519.Verify(controller,env.Body,env.Signature) {
		return nil,errors.New("invalid signed standby envelope")
	}
	var body standbyBody
	if !standbyCanonical(env.Body,&body) || body.Version!=1 || body.Purpose!=standbyPurpose || body.Controller!=BindingID(controller) || body.Recipient!=identity.Recipient().String() || body.Sequence!=sequence || body.Previous!=previous || len(body.Ledger)>MaxState || body.LedgerSHA256!=standbyDigest(body.Ledger) {
		return nil,errors.New("standby checkpoint identity, chain or digest mismatch")
	}
	var l Ledger
	if !standbyCanonical(body.Ledger,&l) || l.Controller!=body.Controller || l.Validate()!=nil {
		return nil,errors.New("invalid standby ledger")
	}
	return &StandbyCheckpoint{Sequence:body.Sequence,Digest:standbyDigest(env.Body),Ledger:&l},nil
}
