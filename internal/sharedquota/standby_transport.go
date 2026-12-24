//go:build linux

package sharedquota

import (
	"bufio"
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
const standbyHandoverMagic = "RVHNDOV1"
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

// The same strictly restricted SSH capability accepts either one bounded
// checkpoint or one signed terminal handover proposal. It still cannot
// initialize, transfer private keys, re-pin a node, execute shell or promote.
func ReceiveStandbyCheckpoint(r io.Reader,w io.Writer,dir string,controller ed25519.PublicKey,identity *age.X25519Identity,ackKey ed25519.PrivateKey) error {
 in:=bufio.NewReader(r)
 magic,err:=in.Peek(8);if err!=nil{return errors.New("invalid standby request header")}
 var reply []byte
 if string(magic)==standbyHandoverMagic{
  proposal,err:=readStandbyHandoverFrame(in);if err!=nil{return err}
  reply,err=SealStandbyHandover(dir,controller,identity,ackKey,proposal)
  if err!=nil{return errors.New("standby handover not sealed")}
 }else{
  seq,prev,wire,err:=readStandbyFrame(in);if err!=nil{return err}
  reply,err=AcceptStandbyCheckpoint(dir,wire,controller,identity,ackKey,seq,prev)
  if err!=nil{return errors.New("standby checkpoint not acknowledged")}
 }
 n,err:=w.Write(reply)
 if err!=nil||n!=len(reply){return errors.New("standby response delivery failed; retry exact request")}
 return nil
}

func standbyHandoverFrame(proposal []byte)([]byte,error){
 if len(proposal)==0||len(proposal)>maxHandoverProof{return nil,errors.New("invalid handover frame length")}
 header:=make([]byte,12);copy(header,standbyHandoverMagic);binary.BigEndian.PutUint32(header[8:12],uint32(len(proposal)))
 return append(header,proposal...),nil
}
func readStandbyHandoverFrame(r io.Reader)([]byte,error){
 header:=make([]byte,12)
 if _,e:=io.ReadFull(r,header);e!=nil||string(header[:8])!=standbyHandoverMagic{return nil,errors.New("invalid handover frame")}
 n:=binary.BigEndian.Uint32(header[8:12]);if n==0||n>maxHandoverProof{return nil,errors.New("handover frame exceeds limit")}
 proposal:=make([]byte,int(n));if _,e:=io.ReadFull(r,proposal);e!=nil{return nil,errors.New("truncated handover frame")}
 var extra [1]byte
 if n,e:=io.ReadFull(r,extra[:]);n!=0||e!=io.EOF{return nil,errors.New("trailing or incomplete handover frame")}
 return proposal,nil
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

// SendStandbyHandover uses the same fixed command and separately pinned SSH
// identity. PrimaryReplica.Handover authenticates the returned seal against
// the exact retained proposal and the acknowledged checkpoint. No network
// response alone authorizes promotion.
func SendStandbyHandover(ctx context.Context,peer StandbySSHPeer,proposal []byte)([]byte,error){
 frame,err:=standbyHandoverFrame(proposal);if err!=nil{return nil,err}
 ctx,cancel:=context.WithTimeout(ctx,standbySSHTimeout);defer cancel()
 client,err:=peer.connect(ctx);if err!=nil{return nil,err};defer client.Close()
 session,err:=client.NewSession();if err!=nil{return nil,err};defer session.Close()
 session.Stdin=bytes.NewReader(frame)
 var out standbyACKBuffer;session.Stdout=&out;session.Stderr=io.Discard
 if err=session.Run(StandbyReceiveCommand);err!=nil||ctx.Err()!=nil{return nil,errors.New("standby terminal seal unavailable; retry exact proposal")}
 return append([]byte(nil),out.buf.Bytes()...),nil
}
