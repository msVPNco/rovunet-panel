package clientexport

import (
 "encoding/base64"
 "net/url"
 "strings"

 "github.com/msVPNco/rovunet-panel/internal/clientcfg"
 "github.com/msVPNco/rovunet-panel/internal/geocountry"
)

// labelCountry touches only the presentation field in each exported format.
// IDs, credentials, collection IDs, protocol settings and tokens remain byte-identical.
func labelCountry(link, code, id string) string {
 if !geocountry.Valid(code)||link==""{return link}
 for _,prefix:=range []string{"rovunet://","slipnet://","veyra://"}{
  if !strings.HasPrefix(link,prefix){continue}
  raw,e:=base64.StdEncoding.DecodeString(strings.TrimPrefix(link,prefix));if e!=nil{return link}
  fields:=strings.Split(string(raw),"|");if len(fields)<=clientcfg.FName{return link}
  fields[clientcfg.FName]=geocountry.Label(code,fields[clientcfg.FName]);return prefix+base64.StdEncoding.EncodeToString([]byte(strings.Join(fields,"|")))
 }
 u,e:=url.Parse(link);if e!=nil{return link}
 switch u.Scheme{case "vless","ss","trojan","hysteria2","hy2","tuic","anytls","mieru","mierus","trusttunnel","wireguard","socks5","ssh","naive+https":default:return link}
 name:=u.Fragment;if name==""{name=clientcfg.ProfileDisplayName(id);if name==""{name=id}}
 // Replace only the URI fragment rather than reconstructing credential/query encodings.
 before,_,_:=strings.Cut(link,"#");u=&url.URL{Fragment:geocountry.Label(code,name)}
 return before+"#"+u.EscapedFragment()
}
