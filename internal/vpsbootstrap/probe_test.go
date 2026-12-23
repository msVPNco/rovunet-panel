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

type sshFixture struct { addr, fingerprint string; passwords, commands atomic.Int32 }

func fixture(t *testing.T, response string) *sshFixture {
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
				if req.Type!="exec" || ssh.Unmarshal(req.Payload,&payload)!=nil || payload.Command!=probeCommand {
					_ = req.Reply(false,nil);continue
				}
				f.commands.Add(1)
				_ = req.Reply(true,nil)
				_,_ = io.WriteString(ch,response)
				_,_ = ch.SendRequest("exit-status",false,ssh.Marshal(struct{Status uint32}{0}))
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
