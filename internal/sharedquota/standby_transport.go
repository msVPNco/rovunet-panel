//go:build linux

package sharedquota

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"regexp"
	"strconv"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
)

// This is a separate, fixed SSH capability, not the existing node-management
// agent. Install only on a dedicated key after independent host pin verification.
// The timeout also bounds a receiver whose authenticated sender never closes stdin.
const StandbyReceiveCommand = "/usr/local/bin/rovunet standby-receive"
const standbyForcedCommand = "/usr/bin/timeout --signal=KILL 300s " + StandbyReceiveCommand
const standbyFrameMagic = "RVSTBY01"
const standbyFrameSize = 8+8+64+4
const standbySSHTimeout = 240*time.Second

// StandbyAuthorizedKeyLine constructs the exact restricted line. It does not
// edit authorized_keys, create accounts, or permit using a node-agent key for
// both roles. Key provisioning and duplicate-key rejection are separate gates.
func StandbyAuthorizedKeyLine(key ssh.PublicKey) (string,error) {
	if key==nil || key.Type()!=ssh.KeyAlgoED25519 {
		return "",errors.New("standby requires a dedicated Ed25519 SSH key")
	}
	canonical,err:=ssh.ParsePublicKey(key.Marshal())
	if err!=nil || canonical.Type()!=ssh.KeyAlgoED25519 {
		return "",errors.New("invalid standby SSH public key")
	}
	return `restrict,command="`+standbyForcedCommand+`" `+string(ssh.MarshalAuthorizedKey(canonical)),nil
}

func standbyHeader(sequence uint64,previous string,size int) ([]byte,error) {
	if !standbyPosition(sequence,previous) || size<=0 || size>maxStandbyWire {
		return nil,errors.New("invalid standby request frame")
	}
	header:=make([]byte,standbyFrameSize)
	copy(header,standbyFrameMagic)
	binary.BigEndian.PutUint64(header[8:16],sequence)
	copy(header[16:80],previous)
	binary.BigEndian.PutUint32(header[80:84],uint32(size))
	return header,nil
}

func readStandbyFrame(r io.Reader) (sequence uint64,previous string,wire []byte,err error) {
	header:=make([]byte,standbyFrameSize)
	if _,err=io.ReadFull(r,header);err!=nil || string(header[:8])!=standbyFrameMagic {
		return 0,"",nil,errors.New("invalid standby request header")
	}
	sequence=binary.BigEndian.Uint64(header[8:16])
	if sequence==1 {
		if !bytes.Equal(header[16:80],make([]byte,64)) {
			return 0,"",nil,errors.New("invalid initial standby request")
		}
	} else {
		previous=string(header[16:80])
	}
	size:=binary.BigEndian.Uint32(header[80:84])
	if !standbyPosition(sequence,previous) || size==0 || uint64(size)>uint64(maxStandbyWire) {
		return 0,"",nil,errors.New("invalid standby request position or length")
	}
	wire=make([]byte,int(size))
	if _,err=io.ReadFull(r,wire);err!=nil {
		return 0,"",nil,errors.New("truncated standby request")
	}
	var extra [1]byte
	if n,e:=io.ReadFull(r,extra[:]);n!=0 || e!=io.EOF {
		return 0,"",nil,errors.New("trailing or incomplete standby request")
	}
	return sequence,previous,wire,nil
}

// ReceiveStandbyCheckpoint receives only one exact frame and emits only the
// durable ACK. No protocol request can initialize a store, change pins,
// download plaintext, execute commands, or promote an authority.
func ReceiveStandbyCheckpoint(r io.Reader,w io.Writer,dir string,controller ed25519.PublicKey,identity *age.X25519Identity,ackKey ed25519.PrivateKey) error {
	seq,prev,wire,err:=readStandbyFrame(r)
	if err!=nil {return err}
	ack,err:=AcceptStandbyCheckpoint(dir,wire,controller,identity,ackKey,seq,prev)
	if err!=nil {return errors.New("standby checkpoint not acknowledged")}
	n,err:=w.Write(ack)
	if err!=nil || n!=len(ack) {return errors.New("standby ACK delivery failed; retry exact checkpoint")}
	return nil
}

type StandbySSHPeer struct {
	Address string // host:port
	User string
	HostKey ssh.PublicKey // exact independently verified host key
	Signer ssh.Signer // dedicated, independently provisioned transport key
}

var standbySSHUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func (p StandbySSHPeer) connect(ctx context.Context) (*ssh.Client,error) {
	host,port,err:=net.SplitHostPort(p.Address)
	n,e:=strconv.Atoi(port)
	if err!=nil || e!=nil || host=="" || n<1 || n>65535 || !standbySSHUser.MatchString(p.User) ||
		p.HostKey==nil || p.HostKey.Type()!=ssh.KeyAlgoED25519 || p.Signer==nil || p.Signer.PublicKey().Type()!=ssh.KeyAlgoED25519 {
		return nil,errors.New("invalid standby SSH endpoint or independent key pins")
	}
	d:=&net.Dialer{Timeout:10*time.Second}
	conn,err:=d.DialContext(ctx,"tcp",p.Address)
	if err!=nil {return nil,errors.New("standby SSH connection unavailable")}
	deadline,ok:=ctx.Deadline()
	if !ok {conn.Close();return nil,errors.New("standby SSH deadline required")}
	if err=conn.SetDeadline(deadline);err!=nil {conn.Close();return nil,err}
	// The caller always closes the client. A context cancellation also closes
	// the socket while handshaking, sending or waiting for the durable ACK.
	stop:=context.AfterFunc(ctx,func(){_ = conn.Close()})
	config:=&ssh.ClientConfig{
		User:p.User,
		Auth:[]ssh.AuthMethod{ssh.PublicKeys(p.Signer)},
		HostKeyCallback:ssh.FixedHostKey(p.HostKey),
		HostKeyAlgorithms:[]string{ssh.KeyAlgoED25519},
	}
	c,ch,req,err:=ssh.NewClientConn(conn,p.Address,config)
	if err!=nil {stop();conn.Close();return nil,errors.New("standby SSH authentication or host pin failed")}
	return ssh.NewClient(c,ch,req),nil
}

type standbyACKBuffer struct { buf bytes.Buffer }
func (b *standbyACKBuffer) Write(p []byte)(int,error) {
	if len(p)>4096-b.buf.Len(){return 0,errors.New("oversized standby SSH response")}
	return b.buf.Write(p)
}

// SendStandbyCheckpoint returns success only after verifying the exact durable
// ACK for the caller's expected checkpoint hash. Errors are ambiguous: retain
// the sealed request/journal and retry it, never reuse the sequence for a
// different ledger or release escrow on a transport error.
func SendStandbyCheckpoint(ctx context.Context,peer StandbySSHPeer,controller ed25519.PublicKey,recipient *age.X25519Recipient,standby ed25519.PublicKey,sequence uint64,previous,digest string,wire []byte) ([]byte,error) {
	if _,err:=makeStandbyPins(controller,recipient,standby);err!=nil{return nil,err}
	if !standbyPosition(2,digest){return nil,errors.New("invalid expected checkpoint digest")}
	header,err:=standbyHeader(sequence,previous,len(wire))
	if err!=nil{return nil,err}
	ctx,cancel:=context.WithTimeout(ctx,standbySSHTimeout)
	defer cancel()
	client,err:=peer.connect(ctx)
	if err!=nil{return nil,err}
	defer client.Close()
	s,err:=client.NewSession()
	if err!=nil{return nil,errors.New("standby SSH session unavailable")}
	defer s.Close()
	s.Stdin=io.MultiReader(bytes.NewReader(header),bytes.NewReader(wire))
	var out standbyACKBuffer
	s.Stdout=&out
	s.Stderr=io.Discard
	if err=s.Run(StandbyReceiveCommand);err!=nil || ctx.Err()!=nil {
		return nil,errors.New("standby SSH operation not acknowledged; retry exact checkpoint")
	}
	raw:=out.buf.Bytes()
	if err=VerifyStandbyACK(raw,controller,recipient,standby,sequence,previous,digest);err!=nil{
		return nil,errors.New("standby SSH response was not the expected durable ACK")
	}
	return append([]byte(nil),raw...),nil
}
