// Package federation implements the isolated, opt-in multi-node preview.
// A signed node snapshot carries only a specifically selected unlimited account.
// It intentionally does not modify account records, quotas or published URLs.
package federation

import (
 "bytes"
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "io"
 "strings"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/geocountry"
)

const MaxFeed = 2*1024*1024
const MaxSnapshot = 8*1024*1024
const MaxNodes = 32
const MaxItems = 1000
const MaxAge = 30*time.Minute

type Item struct {ID string `json:"id"`; Link string `json:"link"`}
type Feed struct {Version int `json:"version"`; Name string `json:"name"`; Items []Item `json:"items"`}
type Snapshot struct {
 Version int `json:"version"`
 NodeID string `json:"node_id"`
 AccountID string `json:"account_id"`
 PeriodID string `json:"period_id"`
 Country string `json:"country"`
 Issued time.Time `json:"issued"`
 Unlimited bool `json:"unlimited"`
 Android Feed `json:"android"`
 Windows Feed `json:"windows"`
}
type Envelope struct {Payload []byte `json:"payload"`; Signature []byte `json:"signature"`}
type Member struct {
 NodeID string `json:"node_id"`
 AccountID string `json:"account_id"`
 PeriodID string `json:"period_id"`
 PublicKey []byte `json:"public_key"`
 SnapshotFile string `json:"snapshot_file"`
}
type Manifest struct {Version int `json:"version"`; AccountID string `json:"account_id"`; PeriodID string `json:"period_id"`; Nodes []Member `json:"nodes"`}

func ID(s string)bool{if len(s)!=32{return false};_,e:=hex.DecodeString(s);return e==nil&&strings.ToLower(s)==s}
func parseStrict(data []byte,dst any)error{d:=json.NewDecoder(bytes.NewReader(data));d.DisallowUnknownFields();if e:=d.Decode(dst);e!=nil{return e};if e:=d.Decode(new(any));e!=io.EOF{return fmt.Errorf("trailing JSON data")};return nil}
func DecodeManifest(data []byte)(Manifest,error){var m Manifest;if len(data)>128*1024{return m,fmt.Errorf("manifest too large")};if e:=parseStrict(data,&m);e!=nil{return m,fmt.Errorf("invalid node manifest")};if m.Version!=1||!ID(m.AccountID)||!ID(m.PeriodID)||len(m.Nodes)==0||len(m.Nodes)>MaxNodes{return m,fmt.Errorf("invalid node roster")};seen:=map[string]bool{};keys:=map[string]bool{};for _,n:=range m.Nodes{if !ID(n.NodeID)||!ID(n.AccountID)||!ID(n.PeriodID)||len(n.PublicKey)!=ed25519.PublicKeySize||n.SnapshotFile==""||seen[n.NodeID]||keys[string(n.PublicKey)]{return m,fmt.Errorf("invalid or duplicate enrolled node")};seen[n.NodeID]=true;keys[string(n.PublicKey)]=true};return m,nil}
func DecodeFeed(data []byte)(Feed,error){var f Feed;if len(data)>MaxFeed{return f,fmt.Errorf("feed too large")};if e:=parseStrict(data,&f);e!=nil{return f,fmt.Errorf("invalid feed")};return f,validateFeed(f)}
func validateFeed(f Feed)error{if f.Version!=1||len([]rune(f.Name))>120||len(f.Items)>MaxItems{return fmt.Errorf("invalid feed shape")};seen:=map[string]bool{};for _,p:=range f.Items{if strings.TrimSpace(p.ID)==""||len([]rune(p.ID))>200||seen[p.ID]||len(p.Link)>MaxFeed||!validLink(p.Link){return fmt.Errorf("invalid or duplicate feed item")};seen[p.ID]=true};return nil}
func validLink(s string)bool{if strings.ContainsAny(s,"\r\n\x00"){return false};scheme,_,ok:=strings.Cut(s,"://");if !ok{return false};switch scheme{case "rovunet","slipnet","veyra","vless","ss","trojan","hysteria2","hy2","tuic","anytls","mieru","wireguard","socks5","ssh":return true};return false}
func validateSnapshot(s Snapshot)error{if s.Version!=1||!ID(s.NodeID)||!ID(s.AccountID)||!ID(s.PeriodID)||!s.Unlimited||s.Issued.IsZero()||s.Country!=""&&!geocountry.Valid(s.Country){return fmt.Errorf("invalid or non-unlimited node snapshot")};if e:=validateFeed(s.Android);e!=nil{return e};return validateFeed(s.Windows)}
func Sign(s Snapshot,key ed25519.PrivateKey)([]byte,error){if len(key)!=ed25519.PrivateKeySize{return nil,fmt.Errorf("invalid node key")};if e:=validateSnapshot(s);e!=nil{return nil,e};payload,e:=json.Marshal(s);if e!=nil{return nil,e};env:=Envelope{Payload:payload,Signature:ed25519.Sign(key,payload)};out,e:=json.Marshal(env);if e==nil&&len(out)>MaxSnapshot{return nil,fmt.Errorf("snapshot too large")};return out,e}
func Verify(data []byte,n Member,now time.Time)(Snapshot,error){var s Snapshot;var env Envelope;if len(data)>MaxSnapshot||len(n.PublicKey)!=ed25519.PublicKeySize{return s,fmt.Errorf("invalid snapshot size or key")};if e:=parseStrict(data,&env);e!=nil||len(env.Signature)!=ed25519.SignatureSize||!ed25519.Verify(ed25519.PublicKey(n.PublicKey),env.Payload,env.Signature){return s,fmt.Errorf("snapshot signature invalid")};if e:=parseStrict(env.Payload,&s);e!=nil{return Snapshot{},fmt.Errorf("invalid signed snapshot")};if e:=validateSnapshot(s);e!=nil{return Snapshot{},e};if s.NodeID!=n.NodeID||s.AccountID!=n.AccountID||s.PeriodID!=n.PeriodID{return Snapshot{},fmt.Errorf("node/account/period mismatch")};if s.Issued.After(now.Add(time.Minute))||now.Sub(s.Issued)>MaxAge{return Snapshot{},fmt.Errorf("stale or future snapshot")};return s,nil}

// Combine preserves every local ID and assigns stable, collision-resistant IDs
// to node items. No raw proxy data is changed; auth/trust companions are NOT
// federated here. This output is for isolated import review, not live publishing.
func Combine(local Feed,nodes []Snapshot,platform,localNode string)([]byte,error){
 if e:=validateFeed(local);e!=nil{return nil,e};if platform!="android"&&platform!="windows"{return nil,fmt.Errorf("unknown platform")};if len(nodes)>MaxNodes{return nil,fmt.Errorf("too many nodes")}
 out:=Feed{Version:1,Name:local.Name,Items:append([]Item{},local.Items...)};seen:=map[string]bool{};for _,p:=range out.Items{seen[p.ID]=true};nodeSeen:=map[string]bool{localNode:true}
 for _,n:=range nodes{if e:=validateSnapshot(n);e!=nil{return nil,e};if nodeSeen[n.NodeID]{return nil,fmt.Errorf("duplicate or self node")};nodeSeen[n.NodeID]=true;f:=n.Android;if platform=="windows"{f=n.Windows};for _,p:=range f.Items{h:=sha256.Sum256([]byte(n.NodeID+"\x00"+p.ID));id:="node:"+hex.EncodeToString(h[:]);if seen[id]{return nil,fmt.Errorf("federated ID collision")};seen[id]=true;out.Items=append(out.Items,Item{ID:id,Link:p.Link});if len(out.Items)>MaxItems{return nil,fmt.Errorf("combined item limit exceeded")}}}
 data,e:=json.MarshalIndent(out,"","  ");if e==nil&&len(data)>MaxFeed{return nil,fmt.Errorf("combined feed byte limit exceeded")};return data,e
}
