package geocountry

import (
 "bytes"
 "compress/gzip"
 "context"
 "encoding/csv"
 "errors"
 "fmt"
 "io"
 "net/http"
 "net/netip"
 "os"
 "path/filepath"
 "strings"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/safefile"
)

const maxCompressed int64 = 64<<20
const maxCSV int64 = 192<<20
const ipURL = "https://api64.ipify.org"

// Only fixed HTTPS origins, no environment proxy or redirects. Requests contain
// no user information, profile credentials, or configuration addresses.
func client(timeout time.Duration) *http.Client {
 tr:=http.DefaultTransport.(*http.Transport).Clone();tr.Proxy=nil;tr.DisableCompression=true
 return &http.Client{Transport:tr,Timeout:timeout,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
}

var reserved = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"),netip.MustParsePrefix("192.0.2.0/24"),netip.MustParsePrefix("198.51.100.0/24"),netip.MustParsePrefix("203.0.113.0/24"),netip.MustParsePrefix("198.18.0.0/15"),netip.MustParsePrefix("2001:db8::/32"),netip.MustParsePrefix("240.0.0.0/4"),netip.MustParsePrefix("0.0.0.0/8")}
func public(a netip.Addr) bool {
 a=a.Unmap();if !a.IsGlobalUnicast()||a.IsPrivate(){return false};for _,p:=range reserved{if p.Contains(a){return false}};return true
}

// Address detects the node's own public address, not a customer's address. A
// configured public literal wins; never resolve a CDN hostname as if it were the node.
func Address(ctx context.Context, configured, direct string) (netip.Addr,error) {
 for _,s:=range []string{configured,direct}{if a,e:=netip.ParseAddr(s);e==nil&&public(a){return a.Unmap(),nil}}
 req,e:=http.NewRequestWithContext(ctx,http.MethodGet,ipURL,nil);if e!=nil{return netip.Addr{},e}
 res,e:=client(6*time.Second).Do(req);if e!=nil{return netip.Addr{},fmt.Errorf("public address detection unavailable")};defer res.Body.Close()
 if res.StatusCode!=http.StatusOK{return netip.Addr{},fmt.Errorf("public address detection unavailable")}
 b,e:=io.ReadAll(io.LimitReader(res.Body,129));if e!=nil||len(b)>128{return netip.Addr{},fmt.Errorf("invalid public address response")}
 a,e:=netip.ParseAddr(strings.TrimSpace(string(b)));if e!=nil||!public(a){return netip.Addr{},fmt.Errorf("no public address detected")};return a.Unmap(),nil
}

// Lookup reads the documented three-column DB-IP Country Lite CSV format.
// Read through EOF (including the gzip checksum) before trusting a match.
func Lookup(r io.Reader, ip netip.Addr)(string,error){
 if !public(ip){return "",fmt.Errorf("not a public IP")};ip=ip.Unmap()
 limited:=&io.LimitedReader{R:r,N:maxCSV+1}
 csvr:=csv.NewReader(limited);csvr.FieldsPerRecord=3;csvr.ReuseRecord=true
 found:="";rows:=0
 for {row,e:=csvr.Read();if errors.Is(e,io.EOF){break};if e!=nil{return "",fmt.Errorf("invalid DB-IP CSV: %w",e)};rows++
  lo,e1:=netip.ParseAddr(row[0]);hi,e2:=netip.ParseAddr(row[1]);code:=row[2]
  if e1!=nil||e2!=nil||lo.BitLen()!=hi.BitLen()||lo.Compare(hi)>0{return "",fmt.Errorf("invalid DB-IP range")}
  if !Valid(code){continue} // unknown/unassigned country, never guess
  if ip.BitLen()==lo.BitLen()&&lo.Compare(ip)<=0&&hi.Compare(ip)>=0{if found!=""&&found!=code{return "",fmt.Errorf("conflicting DB-IP country")};found=code}
 }
 if rows==0||limited.N<=0{return "",fmt.Errorf("invalid DB-IP dataset size")};if found==""{return "",fmt.Errorf("country unknown")};return found,nil
}
func lookupGzip(r io.Reader,ip netip.Addr)(string,error){g,e:=gzip.NewReader(r);if e!=nil{return "",e};defer g.Close();return Lookup(g,ip)}

func cached(path string,ip netip.Addr)(string,error){f,e:=os.Open(path);if e!=nil{return "",e};defer f.Close();return lookupGzip(f,ip)}

// Detect uses a monthly local cache. Download a new version atomically after
// fully validating it, and fall back at most one month during availability gaps.
func Detect(ctx context.Context,configPath string,ip netip.Addr,now time.Time)(string,string,error){
 if configPath==""||!public(ip){return "","",fmt.Errorf("geographic detection requires a loaded config and a public IP")}
 dir:=filepath.Dir(configPath)
 month:=now.UTC().Format("2006-01")
 previous:=now.UTC().AddDate(0,0,-now.UTC().Day()).Format("2006-01")
 for _,m:=range []string{month,previous}{
  p:=filepath.Join(dir,"dbip-country-lite-"+m+".csv.gz")
  if code,e:=cached(p,ip);e==nil{return code,m,nil}
  if m!=month {continue}
  req,e:=http.NewRequestWithContext(ctx,http.MethodGet,"https://download.db-ip.com/free/dbip-country-lite-"+m+".csv.gz",nil);if e!=nil{continue}
  res,e:=client(90*time.Second).Do(req);if e!=nil{continue}
  if res.StatusCode!=http.StatusOK||res.ContentLength>maxCompressed {res.Body.Close();continue}
  b,e:=io.ReadAll(io.LimitReader(res.Body,maxCompressed+1));res.Body.Close();if e!=nil||int64(len(b))>maxCompressed{continue}
  code,e:=lookupGzip(bytes.NewReader(b),ip);if e!=nil{continue}
  if e=safefile.Write(p,b,0600);e!=nil{return "","",e}
  return code,m,nil
 }
 return "","",fmt.Errorf("country database or lookup unavailable; existing location retained until stale")
}
