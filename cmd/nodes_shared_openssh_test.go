package cmd

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "errors"
 "net"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
 "golang.org/x/crypto/ssh"
)

func TestSharedQuotaOpenSSHFixture(t *testing.T){
 if os.Getenv("ROVUNET_ISOLATED_SSHD")!="1"{t.Skip("requires dedicated mount/network namespace fixture")}
 if os.Geteuid()!=0{t.Fatal("fixture requires root")}
 for _,ns:=range []string{"mnt","net"}{
  own,e:=os.Readlink("/proc/self/ns/"+ns);if e!=nil{t.Fatal(e)}
  init,e:=os.Readlink("/proc/1/ns/"+ns);if e!=nil||own==init{t.Fatal("not isolated",ns,e)}
 }
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 n:=sharedquota.Node{Host:"127.0.0.1",Port:22222,SSHKey:"/root/management",KnownHosts:"/root/known_hosts"}
 payload:=[]byte("fixture-payload")
 out,e:=sshNode(ctx,n,payload)
 if e!=nil||string(out)!="rv-fixture-agent:fixture-payload"{t.Fatal("actual key-only sshNode failed",e,string(out))}
 wrong:=n;wrong.KnownHosts="/root/wrong_hosts"
 if _,e=sshNode(ctx,wrong,payload);e==nil{t.Fatal("wrong host pin accepted")}
 wrong=n;wrong.SSHKey="/root/wrong_key"
 if _,e=sshNode(ctx,wrong,payload);e==nil{t.Fatal("wrong auth key accepted")}
 key,e:=os.ReadFile(n.SSHKey);if e!=nil{t.Fatal(e)}
 signer,e:=ssh.ParsePrivateKey(key);if e!=nil{t.Fatal(e)}
 public,e:=os.ReadFile("/root/host.pub");if e!=nil{t.Fatal(e)}
 host,_,_,_,e:=ssh.ParseAuthorizedKey(public);if e!=nil{t.Fatal(e)}
 client,e:=ssh.Dial("tcp","127.0.0.1:22222",&ssh.ClientConfig{
  User:"root",HostKeyCallback:ssh.FixedHostKey(host),Auth:[]ssh.AuthMethod{ssh.PublicKeys(signer)},Timeout:5*time.Second,
 });if e!=nil{t.Fatal(e)};defer client.Close()
 session,e:=client.NewSession();if e!=nil{t.Fatal(e)}
 session.Stdin=bytes.NewReader(payload)
 out,e=session.Output("printf forbidden-shell-execution")
 session.Close()
 if e!=nil||string(out)!="rv-fixture-agent:fixture-payload"{t.Fatal("forced command did not override requested command",e,string(out))}
 session,e=client.NewSession();if e!=nil{t.Fatal(e)}
 if e=session.RequestPty("xterm",24,80,ssh.TerminalModes{});e==nil{t.Fatal("restricted key allocated PTY")};session.Close()
 conn,e:=client.Dial("tcp","127.0.0.1:22222")
 if e==nil{conn.Close();t.Fatal("restricted key permitted port forwarding")}
}

func TestSharedQuotaVerifiedEnrollmentGate(t *testing.T){
 ctx:=context.Background();dir:=filepath.Join(t.TempDir(),"manager")
 if e:=secureDirectory(dir);e!=nil{t.Fatal(e)}
 key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
 pub:=key.Public().(ed25519.PublicKey)
 l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(pub)}
 if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 np,nk,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 ident,e:=persistNodeSSHIdentity(ctx,dir,"192.0.2.1",fixtureHostKey(t));if e!=nil{t.Fatal(e)}
 n:=sharedquota.Node{ID:sharedquota.ID(),Host:ident.Host,Port:22,SSHKey:ident.KeyPath,KnownHosts:ident.KnownHostsPath,PublicKey:np}
 bad:=func(context.Context,sharedquota.Node,[]byte)([]byte,error){return nil,errors.New("offline")}
 ledgerPath:=filepath.Join(dir,"ledger.json")
 before,e:=os.ReadFile(ledgerPath);if e!=nil{t.Fatal(e)}
 if e=enrollVerifiedNode(ctx,dir,n,bad);e==nil{t.Fatal("offline node enrolled")}
 after,e:=os.ReadFile(ledgerPath);if e!=nil||!bytes.Equal(before,after){t.Fatal("failed enrollment modified ledger",e)}
 successful:=func(_ context.Context,node sharedquota.Node,raw []byte)([]byte,error){
  q,e:=sharedquota.VerifyReadyRequest(raw,pub,node.ID,time.Now());if e!=nil{return nil,e}
  return sharedquota.ReadyReply(q,nk,func()error{return nil})
 }
 if e=enrollVerifiedNode(ctx,dir,n,successful);e!=nil{t.Fatal(e)}
 saved,_,e:=loadManager(dir);if e!=nil||saved.Node(n.ID)==nil||len(saved.Nodes)!=1{t.Fatal("verified node not enrolled",e)}
 before,e=os.ReadFile(ledgerPath);if e!=nil{t.Fatal(e)}
 if e=enrollVerifiedNode(ctx,dir,n,successful);e!=nil{t.Fatal("exact verified retry failed",e)}
 after,e=os.ReadFile(ledgerPath);if e!=nil||!bytes.Equal(before,after){t.Fatal("retry rewrote ledger",e)}
 n.Host=net.IPv4(192,0,2,2).String()
 if e=enrollVerifiedNode(ctx,dir,n,successful);e==nil{t.Fatal("changed identity accepted")}
}
