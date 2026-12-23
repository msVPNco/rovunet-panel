package vpsbootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestEndpoint(t *testing.T) {
	for in,want := range map[string]string{"192.0.2.1":"192.0.2.1:22","2001:db8::1":"[2001:db8::1]:22"} {
		got,e:=endpoint(in); if e!=nil || got!=want { t.Fatalf("endpoint %s: %q %v",in,got,e) }
	}
	for _,input:=range []string{"","localhost","192.0.2.1:22","127.0.0.1","::1","0.0.0.0","ff02::1","fe80::1%eth0","192.0.2.1; touch /tmp/x"} {
		if _,e:=endpoint(input); e==nil { t.Fatalf("accepted invalid endpoint: %q",input) }
	}
}

func TestProbeStrictResponse(t *testing.T) {
	for _,arch:=range []string{"x86_64","aarch64"} {
		r,e:=parseProbe(arch+"\nfresh\nsystemd\ntools\n")
		if e!=nil || !r.Ready() { t.Fatalf("valid response: %v %v",r,e) }
	}
	r,e:=parseProbe("x86_64\nexisting\nsystemd\ntools\n")
	if e!=nil || r.Ready() { t.Fatal("existing server incorrectly ready") }
	r,e=parseProbe("aarch64\nfresh\nno-systemd\nno-tools\n")
	if e!=nil || r.Ready() { t.Fatal("missing dependencies incorrectly ready") }
	for _,raw:=range []string{"x86_64\nfresh\nsystemd\ntools\nextra\n","riscv64\nfresh\nsystemd\ntools\n","x86_64\nunknown\nsystemd\ntools\n","x86_64\nfresh\nsystemd\nsecret\n"} {
		if _,e:=parseProbe(raw); e==nil { t.Fatal("malformed remote response accepted") }
	}
	var b limitedBuffer
	if _,e:=io.Copy(&b,strings.NewReader(strings.Repeat("x",513))); e==nil { t.Fatal("unbounded output") }
}

type sshFixture struct { addr, fingerprint string; passwords, commands, prepares atomic.Int32; payloadOK atomic.Bool }

func fixture(t *testing.T, response string) *sshFixture {
	t.Helper()
	return fixtureWithPrepare(t, response, "", 0)
}

func fixtureWithPrepare(t *testing.T, response, preparation string, prepExit uint32) *sshFixture {
	t.Helper()
	return fixtureWithPayload(t,response,preparation,prepExit,prepareScript)
}

func fixtureWithPayload(t *testing.T, response, preparation string, prepExit uint32, expectedPayload string) *sshFixture {
	t.Helper()
	_,key,e:=ed25519.GenerateKey(rand.Reader); if e!=nil { t.Fatal(e) }
	signer,e:=ssh.NewSignerFromKey(key); if e!=nil { t.Fatal(e) }
	l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil { t.Fatal(e) }
	f:=&sshFixture{addr:l.Addr().String(),fingerprint:ssh.FingerprintSHA256(signer.PublicKey())}
	conf:=&ssh.ServerConfig{PasswordCallback:func(m ssh.ConnMetadata,p []byte)(*ssh.Permissions,error){
		f.passwords.Add(1)
		if m.User()!="root" || string(p)!="fixture-only" { return nil,errors.New("test authentication refused") }
		return nil,nil
	}}
	conf.AddHostKey(signer)
	done:=make(chan struct{})
	go func(){
		defer close(done)
		raw,e:=l.Accept();if e!=nil{return};defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(5*time.Second))
		c,chans,requests,e:=ssh.NewServerConn(raw,conf);if e!=nil{return};defer c.Close()
		go ssh.DiscardRequests(requests)
		for incoming:=range chans {
			if incoming.ChannelType()!="session" { _=incoming.Reject(ssh.UnknownChannelType,"session required");continue }
			ch,reqs,e:=incoming.Accept(); if e!=nil{return}
			for req:=range reqs {
				var payload struct{Command string}
				if req.Type!="exec" || ssh.Unmarshal(req.Payload,&payload)!=nil || (payload.Command!=probeCommand && (preparation=="" || payload.Command!=prepareCommand)) {
					_ = req.Reply(false,nil);continue
				}
				_ = req.Reply(true,nil)
				if payload.Command == probeCommand {
					f.commands.Add(1)
					_,_ = io.WriteString(ch,response)
					_,_ = ch.SendRequest("exit-status",false,ssh.Marshal(struct{Status uint32}{0}))
				} else {
					f.prepares.Add(1)
					data, e := io.ReadAll(io.LimitReader(ch, int64(len(expectedPayload)+1)))
					f.payloadOK.Store(e == nil && string(data) == expectedPayload)
					_,_ = io.WriteString(ch,preparation)
					_,_ = ch.SendRequest("exit-status",false,ssh.Marshal(struct{Status uint32}{prepExit}))
				}
				_ = ch.Close()
				break
			}
		}
	}()
	t.Cleanup(func(){_ = l.Close();select{case <-done:case <-time.After(6*time.Second):t.Error("SSH fixture did not terminate")}})
	return f
}

func TestVerifiedPasswordAndReadOnlyProbe(t *testing.T) {
	f:=fixture(t,"x86_64\nfresh\nsystemd\ntools\n")
	confirmed:=false
	r,e:=checkAddress(context.Background(),f.addr,func(fp string)(bool,error){
		confirmed=fp==f.fingerprint
		return confirmed,nil
	},func()(string,error){
		if !confirmed { t.Error("password requested before host verification") }
		return "fixture-only",nil
	})
	if e!=nil || !r.Ready() || f.passwords.Load()!=1 || f.commands.Load()!=1 { t.Fatalf("verified SSH probe: %v %v",r,e) }
}

func TestRejectedHostNeverRequestsPasswordOrCommand(t *testing.T) {
	f:=fixture(t,"x86_64\nfresh\nsystemd\ntools\n")
	_,e:=checkAddress(context.Background(),f.addr,func(string)(bool,error){return false,nil},func()(string,error){
		t.Error("password requested for rejected host")
		return "fixture-only",nil
	})
	if e==nil || f.passwords.Load()!=0 || f.commands.Load()!=0 { t.Fatal("unverified host reached authentication or command") }
}

func TestWrongPasswordDoesNotProbeOrLeak(t *testing.T) {
	f:=fixture(t,"x86_64\nfresh\nsystemd\ntools\n")
	_,e:=checkAddress(context.Background(),f.addr,func(string)(bool,error){return true,nil},func()(string,error){return "wrong-fixture-secret",nil})
	if e==nil || strings.Contains(e.Error(),"wrong-fixture-secret") || f.commands.Load()!=0 || f.passwords.Load()!=1 { t.Fatal("failed authentication leaked or ran a command") }
}

func TestPrepareUsesOneVerifiedConnection(t *testing.T) {
	f:=fixtureWithPrepare(t,"x86_64\nfresh\nsystemd\ntools\n","prepared\n",0)
	r,e:=prepareAddress(context.Background(),f.addr,func(fp string)(bool,error){return fp==f.fingerprint,nil},func()(string,error){return "fixture-only",nil})
	if e!=nil || r.Architecture!="amd64" || r.AlreadyPrepared || f.passwords.Load()!=1 || f.commands.Load()!=1 || f.prepares.Load()!=1 || !f.payloadOK.Load() {
		t.Fatalf("signed preparation exchange failed: %v %v",r,e)
	}
}

func TestPrepareRecognizesExactRetryResponse(t *testing.T) {
	f:=fixtureWithPrepare(t,"aarch64\nexisting\nsystemd\ntools\n","already-prepared\n",0)
	r,e:=prepareAddress(context.Background(),f.addr,func(fp string)(bool,error){return fp==f.fingerprint,nil},func()(string,error){return "fixture-only",nil})
	if e!=nil || r.Architecture!="arm64" || !r.AlreadyPrepared || f.passwords.Load()!=1 || !f.payloadOK.Load() { t.Fatalf("retry response: %v %v",r,e) }
}

func TestPrepareMissingToolsNeverSendsScript(t *testing.T) {
	f:=fixtureWithPrepare(t,"x86_64\nfresh\nsystemd\nno-tools\n","prepared\n",0)
	_,e:=prepareAddress(context.Background(),f.addr,func(string)(bool,error){return true,nil},func()(string,error){return "fixture-only",nil})
	if e==nil || f.prepares.Load()!=0 { t.Fatal("missing tools did not fail before preparation") }
}

func TestPrepareRejectsHostBeforePassword(t *testing.T) {
	f:=fixtureWithPrepare(t,"x86_64\nfresh\nsystemd\ntools\n","prepared\n",0)
	_,e:=prepareAddress(context.Background(),f.addr,func(string)(bool,error){return false,nil},func()(string,error){t.Error("password requested for rejected host"); return "fixture-only",nil})
	if e==nil || f.passwords.Load()!=0 || f.commands.Load()!=0 || f.prepares.Load()!=0 { t.Fatal("unverified prepare proceeded") }
}

func TestPrepareRejectsFailedOrUnexpectedOutput(t *testing.T) {
	for _,test:=range []struct{out string; status uint32}{{"fixture-secret\n",1},{"fixture-secret\n",0},{"prepared\n",1}} {
		f:=fixtureWithPrepare(t,"x86_64\nfresh\nsystemd\ntools\n",test.out,test.status)
		r,e:=prepareAddress(context.Background(),f.addr,func(string)(bool,error){return true,nil},func()(string,error){return "fixture-only",nil})
		if e==nil || strings.Contains(e.Error(),"fixture-secret") || r.Architecture!="" { t.Fatal("failed preparation passed or leaked output") }
	}
}


func TestVerifiedHandshakeProvidesActualPinnedKey(t *testing.T){
 f:=fixture(t,"x86_64\nfresh\nsystemd\ntools\n")
 var captured bool
 err:=withVerifiedClientPinned(context.Background(),f.addr,func(fp string)(bool,error){return fp==f.fingerprint,nil},func()(string,error){return "fixture-only",nil},time.Second*15,func(client *ssh.Client,raw net.Conn,key ssh.PublicKey)error{
  captured=true
  if key==nil||ssh.FingerprintSHA256(key)!=f.fingerprint{t.Fatal("actual verified host key not captured")}
  _,e:=probeClient(client,raw);return e
 })
 if err!=nil||!captured||f.passwords.Load()!=1||f.commands.Load()!=1{t.Fatal("verified key capture failed",err)}
}
