package geocountry

import (
 "bytes"
 "compress/gzip"
 "net/netip"
 "path/filepath"
 "strings"
 "testing"
 "time"
)
func TestLookupCountryAndInvalidData(t *testing.T){
 fixture:="8.8.8.0,8.8.8.255,US\n9.9.9.0,9.9.9.255,DE\n2606:4700::,2606:4700:ffff:ffff:ffff:ffff:ffff:ffff,PL\n"
 for _,tc:=range []struct{ip,want string}{{"8.8.8.8","US"},{"9.9.9.255","DE"},{"2606:4700::1","PL"},{"192.168.1.1",""},{"203.0.113.1",""},{"1.1.1.1",""}}{
  got,e:=Lookup(strings.NewReader(fixture),netip.MustParseAddr(tc.ip));if got!=tc.want||(e!=nil)!=(tc.want==""){t.Fatalf("lookup %s: %s %v",tc.ip,got,e)}
 }
 for _,bad:=range []string{fixture+"invalid\n",fixture+"8.8.8.8,8.8.8.8,DE\n","9.9.9.2,9.9.9.1,DE\n"}{if _,e:=Lookup(strings.NewReader(bad),netip.MustParseAddr("8.8.8.8"));e==nil{t.Fatal("invalid dataset accepted")}}
 var buf bytes.Buffer;g:=gzip.NewWriter(&buf);_,_=g.Write([]byte(fixture));_ = g.Close();b:=buf.Bytes();b[len(b)-1]^=1
 if _,e:=lookupGzip(bytes.NewReader(b),netip.MustParseAddr("8.8.8.8"));e==nil{t.Fatal("corrupt gzip accepted")}
}
func TestStateScopeAndStaleness(t *testing.T){
 path:=filepath.Join(t.TempDir(),"config.json");now:=time.Now().UTC();s:=State{Version:1,ServerID:"s1",Country:"DE",Source:"db-ip",Checked:now}
 if e:=Save(path,s);e!=nil{t.Fatal(e)}
 if Current(path,"s1",now)!="DE"||Current(path,"s2",now)!=""||Current(path,"s1",now.Add(8*24*time.Hour))!="" {t.Fatal("invalid state policy")}
 s.Source="manual";if e:=Save(path,s);e!=nil{t.Fatal(e)};if Current(path,"s1",now.Add(100*24*time.Hour))!="DE"{t.Fatal("manual country lost")}
 if Label("DE","VLESS")!="🇩🇪 [DE] VLESS"||Label("ZZ","VLESS")!="VLESS"||Label("DE",Label("DE","VLESS"))!=Label("DE","VLESS"){t.Fatal("label mismatch")}
}
