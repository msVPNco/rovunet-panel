package cmd

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "net"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"

 "golang.org/x/crypto/ssh"
 "golang.org/x/crypto/ssh/knownhosts"
)
func fixtureHostKey(t *testing.T)ssh.PublicKey{
 t.Helper()
 pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 key,e:=ssh.NewPublicKey(pub);if e!=nil{t.Fatal(e)}
 return key
}
func TestSharedQuotaManagementIdentity(t *testing.T){
 ctx:=context.Background();dir:=filepath.Join(t.TempDir(),"manager")
 host:=fixtureHostKey(t);changed:=fixtureHostKey(t)
 a,e:=persistNodeSSHIdentity(ctx,dir,"192.0.2.1",host);if e!=nil{t.Fatal(e)}
 before,e:=os.ReadFile(a.KeyPath);if e!=nil{t.Fatal(e)}
 pin,e:=os.ReadFile(a.KnownHostsPath);if e!=nil{t.Fatal(e)}
 for _,p:=range []string{a.KeyPath,a.KnownHostsPath}{
  st,e:=os.Stat(p);if e!=nil||st.Mode().Perm()!=0600{t.Fatal("identity file not private",e)}
 }
 // The files must work for actual OpenSSH, not only Go's parser.
 out,e:=exec.Command("ssh-keygen","-y","-f",a.KeyPath).Output();if e!=nil{t.Fatal(e)}
 pub,_,_,_,e:=ssh.ParseAuthorizedKey(out);if e!=nil||!bytes.Equal(pub.Marshal(),a.PublicKey.Marshal()){t.Fatal("OpenSSH private key mismatch",e)}
 if out,e=exec.Command("ssh-keygen","-F","192.0.2.1","-f",a.KnownHostsPath).Output();e!=nil||!strings.Contains(string(out),"ssh-ed25519"){t.Fatal("OpenSSH host pin unavailable",e)}
 cb,e:=knownhosts.New(a.KnownHostsPath);if e!=nil{t.Fatal(e)}
 endpoint:=&net.TCPAddr{IP:net.ParseIP("192.0.2.1"),Port:22}
 if e=cb("192.0.2.1:22",endpoint,host);e!=nil{t.Fatal(e)}
 if e=cb("192.0.2.1:22",endpoint,changed);e==nil{t.Fatal("changed host accepted")}
 b,e:=persistNodeSSHIdentity(ctx,dir,"::ffff:192.0.2.1",host);if e!=nil||b.KeyPath!=a.KeyPath||!bytes.Equal(b.PublicKey.Marshal(),a.PublicKey.Marshal()){t.Fatal("retry changed identity",e)}
 if _,e=persistNodeSSHIdentity(ctx,dir,"192.0.2.1",changed);e==nil{t.Fatal("host rotation silently accepted")}
 got,e:=os.ReadFile(a.KeyPath);if e!=nil||!bytes.Equal(got,before){t.Fatal("key changed",e)}
 got,e=os.ReadFile(a.KnownHostsPath);if e!=nil||!bytes.Equal(got,pin){t.Fatal("pin changed",e)}
 other,e:=persistNodeSSHIdentity(ctx,dir,"2001:db8::1",host);if e!=nil||other.KeyPath==a.KeyPath||bytes.Equal(other.PublicKey.Marshal(),a.PublicKey.Marshal()){t.Fatal("different VPS reused key",e)}
 if _,e=persistNodeSSHIdentity(ctx,dir,"localhost",host);e==nil{t.Fatal("non-IP accepted")}
 if e=os.Remove(a.KeyPath);e!=nil{t.Fatal(e)}
 if _,e=persistNodeSSHIdentity(ctx,dir,"192.0.2.1",host);e==nil{t.Fatal("partial identity rotated")}
 if e=os.Symlink(other.KeyPath,a.KeyPath);e!=nil{t.Fatal(e)}
 if _,e=persistNodeSSHIdentity(ctx,dir,"192.0.2.1",host);e==nil{t.Fatal("symlink accepted")}
}
