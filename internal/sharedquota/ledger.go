package sharedquota

import (
 "encoding/json"
 "errors"
 "fmt"
 "sort"
 "strings"
 "time"
 "unicode"

 "github.com/msVPNco/rovunet-panel/internal/federation"
)

type Node struct{
 ID string `json:"id"`
 Host string `json:"host"`
 Port int `json:"port"`
 SSHKey string `json:"ssh_key"`
 KnownHosts string `json:"known_hosts"`
 PublicKey []byte `json:"public_key"`
 Retired bool `json:"retired,omitempty"`
 Health string `json:"health,omitempty"`
 HealthAt int64 `json:"health_at,omitempty"`
 HealthEpoch int64 `json:"health_epoch,omitempty"`
}
type Allocation struct{
 Grant Grant `json:"grant"`
 State string `json:"state"` // pending, active, closing, closed
 Last *Report `json:"last,omitempty"`
 Observed int64 `json:"observed,omitempty"`
 Charged int64 `json:"charged_gb,omitempty"`
 HealthEpoch int64 `json:"health_epoch,omitempty"`
}
type PeriodSummary struct{Period string; QuotaGB, Confirmed, ChargedGB int64}
type Account struct{
 ID string `json:"id"`
 Token string `json:"token"`
 Name string `json:"name"`
 Period string `json:"period"`
 QuotaGB int64 `json:"quota_gb"`
 Expires int64 `json:"expires"`
 Revoked bool `json:"revoked"`
 Revision int64 `json:"revision"`
 Grants []Allocation `json:"grants"`
 Auto *AutoPolicy `json:"auto,omitempty"`
 History []PeriodSummary `json:"history,omitempty"`
 Legacy *LegacyEscrow `json:"legacy_escrow,omitempty"`
}
type Ledger struct{
 Version int `json:"version"`
 Controller string `json:"controller"`
 Nodes []Node `json:"nodes"`
 Accounts []Account `json:"accounts"`
}
func (l *Ledger) Node(id string)*Node{for i:=range l.Nodes{if l.Nodes[i].ID==id{return &l.Nodes[i]}};return nil}
// A readiness proof has a short lifetime, even if the coordinator stops.
const NodeHealthTTL = 5*time.Minute
func(n Node) Ready(now time.Time)bool{return !n.Retired&&n.Health=="ready"&&n.HealthEpoch>0&&n.HealthAt>0&&n.HealthAt<=now.Unix()&&now.Unix()-n.HealthAt<=int64(NodeHealthTTL/time.Second)}

// Record only the outcome of an authenticated readiness check or a failed
// exchange. A new epoch invalidates old routing receipts without erasing
// confirmed usage, pending bytes, or the outstanding escrow.
func(l *Ledger) RecordHealth(id string,ready bool,now time.Time)error{
 n:=l.Node(id);if n==nil||now.Unix()<=0{return errors.New("invalid health observation")}
 if n.Retired&&ready{return errors.New("retired node cannot become ready")}
 state:="unavailable";if ready{state="ready"}
 changed:=n.Health!=state||(ready&&!n.Ready(now))
 if changed{
  if n.HealthEpoch==int64(^uint64(0)>>1){return errors.New("health epoch exhausted")}
  n.HealthEpoch++
  for i:=range l.Accounts{
   a:=&l.Accounts[i];for _,g:=range a.Grants{if g.Grant.Node==id&&g.State!="closed"{a.Revision++;break}}
  }
 }
 n.Health=state;n.HealthAt=now.Unix()
 return l.Validate()
}
func (l *Ledger) Account(id string)*Account{for i:=range l.Accounts{if l.Accounts[i].ID==id{return &l.Accounts[i]}};return nil}
func (a *Account) Allocation(id string)*Allocation{for i:=range a.Grants{if a.Grants[i].Grant.ID==id{return &a.Grants[i]}};return nil}
func (a Account) ReservedGB()int64{var n int64;if a.Legacy!=nil{if !a.Legacy.Ready{return a.QuotaGB};n=a.Legacy.LocalGB};for _,g:=range a.Grants{if g.State=="closed"{n+=g.Charged}else{n+=g.Grant.GB}};return n}
func (a Account) AvailableGB()int64{return a.QuotaGB-a.ReservedGB()}
func (a Account) Confirmed()int64{var n int64;if a.Legacy!=nil{n=a.Legacy.Confirmed};for _,g:=range a.Grants{if g.Last!=nil{n+=g.Last.Confirmed}};return n}
func (a Account) Pending()int64{var n int64;if a.Legacy!=nil{n=a.Legacy.Pending};for _,g:=range a.Grants{if g.Last!=nil&&g.State!="closed"{n+=g.Last.Pending}};return n}
func (l *Ledger) Validate()error{
 if l.Version!=1||!federation.ID(l.Controller)||len(l.Nodes)>256||len(l.Accounts)>1000{return errors.New("invalid coordinator state")}
 nodes,keys:=map[string]bool{},map[string]bool{}
 epochs:=map[string]int64{}
 activeNodes:=0
 for _,n:=range l.Nodes{if !n.Retired{activeNodes++};if !federation.ID(n.ID)||len(n.PublicKey)!=32||nodes[n.ID]||keys[string(n.PublicKey)]||n.Port<1||n.Port>65535||n.Host==""||n.SSHKey==""||n.KnownHosts==""{return errors.New("invalid or duplicate enrolled node")};if n.Health==""{if n.HealthAt!=0||n.HealthEpoch!=0{return errors.New("invalid unverified node health")}}else if (n.Health!="ready"&&n.Health!="unavailable")||n.HealthAt<=0||n.HealthEpoch<=0{return errors.New("invalid node health")};epochs[n.ID]=n.HealthEpoch;nodes[n.ID]=true;keys[string(n.PublicKey)]=true}
 if activeNodes>32{return errors.New("too many active nodes")}
 accounts,tokens,grants:=map[string]bool{},map[string]bool{},map[string]bool{}
 legacyOperations:=map[string]bool{};periods:=map[string]int{};for _,a:=range l.Accounts{periods[a.Period]++}
 for _,a:=range l.Accounts{
  if !federation.ID(a.ID)||!federation.ID(a.Period)||!federation.ID(a.Token)||accounts[a.ID]||tokens[a.Token]||strings.TrimSpace(a.Name)==""||len([]rune(a.Name))>120||a.QuotaGB<1||a.QuotaGB>MaxGB||a.Expires<=0||a.Revision<1||len(a.Grants)>256||len(a.History)>1000{return errors.New("invalid account state")}
  if a.Auto!=nil {
   if a.Auto.ChunkGB<1||a.Auto.ChunkGB>MaxGB||(!a.Auto.AllNodes&&len(a.Auto.Nodes)==0)||(a.Auto.AllNodes&&len(a.Auto.Nodes)!=0)||len(a.Auto.Nodes)>32{return errors.New("invalid auto allocation policy")}
   seen:=map[string]bool{}
   for _,id:=range a.Auto.Nodes{if !nodes[id]||seen[id]{return errors.New("invalid auto allocation node")};seen[id]=true}
  }
  accounts[a.ID]=true;tokens[a.Token]=true
  var reserved int64
  if a.Legacy!=nil{if e:=validateLegacyEscrow(a);e!=nil{return e};if legacyOperations[a.Legacy.Operation]||periods[a.Period]!=1{return errors.New("duplicate legacy operation or period")};legacyOperations[a.Legacy.Operation]=true;if a.Legacy.Ready{reserved=a.Legacy.LocalGB}else{reserved=a.QuotaGB}}
  for _,g:=range a.Grants{
   s:=g.Grant
   if s.Validate()!=nil||s.Controller!=l.Controller||s.Account!=a.ID||s.Period!=a.Period||s.Expires!=a.Expires||!nodes[s.Node]||(a.Legacy!=nil&&a.Legacy.Server==s.Node)||grants[s.ID]||g.Charged<0||g.Charged>s.GB||g.HealthEpoch<0||g.HealthEpoch>epochs[s.Node]||(g.HealthEpoch>0&&g.Last==nil){return errors.New("invalid allocation binding")}
   grants[s.ID]=true
   if l.Node(s.Node).Retired&&g.State!="closing"&&g.State!="closed"{return errors.New("retired node has open grant")}
   switch g.State{case "pending","active","closing":reserved+=s.GB;if g.Charged!=0{return errors.New("charged live grant")};case "closed":if g.Last==nil||g.Last.Phase!="closed"||g.Charged!=ChargedGB(*g.Last){return errors.New("closed grant has no final receipt")};reserved+=g.Charged;default:return errors.New("invalid grant state")}
   if g.Last!=nil{
    q:=Request{Nonce:g.Last.Nonce,Grant:s,Action:"inspect"}
    if ValidateReport(*g.Last,q)!=nil||g.Observed<=0{return errors.New("invalid saved node receipt")}
   }
  }
  if reserved>a.QuotaGB{return errors.New("global quota overallocated")}
 }
 return nil
}
func (l *Ledger) AddNode(n Node)error{
 if l.Node(n.ID)!=nil{return errors.New("node already enrolled")}
 l.Nodes=append(l.Nodes,n);if e:=l.Validate();e!=nil{l.Nodes=l.Nodes[:len(l.Nodes)-1];return e};return nil
}
// Retire removes a node from routing immediately. Retain its identity
// and every receipt, so an unavailable node cannot release reserved credit.
func(l *Ledger) Retire(id string)error{
 n:=l.Node(id);if n==nil{return errors.New("node not found")}
 if n.Retired{return nil}
 n.Retired=true
 for i:=range l.Accounts{
  a:=&l.Accounts[i];changed:=false
  for j:=range a.Grants{g:=&a.Grants[j];if g.Grant.Node==id&&g.State!="closed"&&g.State!="closing"{g.State="closing";changed=true}}
  if changed{a.Revision++}
 }
 return l.Validate()
}
func (l *Ledger) Create(name string,gb int64,expires time.Time)(string,error){
 a:=Account{ID:ID(),Token:ID(),Period:ID(),Name:strings.TrimSpace(name),QuotaGB:gb,Expires:expires.Unix(),Revision:1}
 l.Accounts=append(l.Accounts,a);if e:=l.Validate();e!=nil{l.Accounts=l.Accounts[:len(l.Accounts)-1];return "",e};return a.ID,nil
}
// CreateAllNodes publishes neither an incomplete account nor a partial policy.
func (l *Ledger) CreateAllNodes(name string,gb,chunk int64,expires,now time.Time)(string,error){
 if strings.IndexFunc(name,unicode.IsControl)>=0||chunk<1||chunk>gb||!expires.After(now){return "",errors.New("invalid shared account policy")}
 id,e:=l.Create(name,gb,expires);if e!=nil{return "",e}
 if e=l.SetAuto(id,&AutoPolicy{AllNodes:true,ChunkGB:chunk});e!=nil{l.Accounts=l.Accounts[:len(l.Accounts)-1];return "",e}
 return id,nil
}
func (l *Ledger) Allocate(account,node string,gb int64,now time.Time)(string,error){
 a:=l.Account(account);if a==nil||l.Node(node)==nil||l.Node(node).Retired||a.Revoked||(a.Legacy!=nil&&(!a.Legacy.Ready||a.Legacy.Server==node))||a.Expires<=now.Unix()||gb<1||gb>a.AvailableGB(){return "",errors.New("allocation exceeds available account credit or account is inactive")}
 for _,g:=range a.Grants{if g.Grant.Node==node&&g.State!="closed"{return "",errors.New("release the node's existing grant before replacing it")}}
 g:=Grant{ID:ID(),Controller:l.Controller,Node:node,Account:a.ID,Period:a.Period,GB:gb,Expires:a.Expires}
 a.Grants=append(a.Grants,Allocation{Grant:g,State:"pending"});a.Revision++
 if e:=l.Validate();e!=nil{a.Grants=a.Grants[:len(a.Grants)-1];a.Revision--;return "",e};return g.ID,nil
}
func (l *Ledger) Release(account,grant string)error{
 a:=l.Account(account);if a==nil||a.Allocation(grant)==nil{return errors.New("allocation not found")}
 g:=a.Allocation(grant);if g.State!="closed"&&g.State!="closing"{g.State="closing";a.Revision++};return nil
}
func (l *Ledger) Revoke(account string)error{
 a:=l.Account(account);if a==nil{return errors.New("account not found")};if a.Legacy!=nil{return errors.New("legacy account requires coordinated local and remote revocation")}
 if !a.Revoked{a.Revoked=true;a.Revision++}
 for i:=range a.Grants{if a.Grants[i].State!="closed"{a.Grants[i].State="closing"}}
 return nil
}
func (l *Ledger) Renew(account string,gb int64,expires time.Time,now time.Time)error{
 a:=l.Account(account);if a==nil||gb<1||gb>MaxGB||!expires.After(now){return errors.New("invalid renewal")};if a.Legacy!=nil{return errors.New("legacy account requires coordinated local and remote renewal")}
 if !a.Revoked&&a.Expires>now.Unix(){return errors.New("revoke previous period before renewal")}
 for _,g:=range a.Grants{if g.State!="closed"{return errors.New("old grants must acknowledge closure before renewing")}}
 a.History=append(a.History,PeriodSummary{a.Period,a.QuotaGB,a.Confirmed(),a.ReservedGB()})
 a.Period=ID();a.QuotaGB=gb;a.Expires=expires.Unix();a.Revoked=false;a.Grants=nil;a.Revision++
 return l.Validate()
}
func (l *Ledger) Request(account,grant string,now time.Time)(Request,error){
 a:=l.Account(account);if a==nil||a.Allocation(grant)==nil{return Request{},errors.New("unknown grant")}
 g:=a.Allocation(grant)
 if g.State=="closed"{return Request{},errors.New("grant closed")}
 action:="inspect"
 if a.Revoked||a.Expires<=now.Unix()||g.State=="closing"{action="close";if g.State!="closing"{g.State="closing";a.Revision++}}
 if action!="close"&&g.State=="pending"{action="open"}
 return Request{Version:1,Action:action,Nonce:ID(),Issued:now.Unix(),Grant:g.Grant},nil
}
func (l *Ledger) Apply(q Request,r Report,now time.Time)error{
 if e:=ValidateReport(r,q);e!=nil{return e}
 a:=l.Account(q.Grant.Account);if a==nil{return errors.New("account removed")}
 g:=a.Allocation(q.Grant.ID);if g==nil||g.Grant!=q.Grant||g.State=="closed"||a.Period!=q.Grant.Period{return errors.New("receipt not current")}
 if (g.State=="closing")!=(q.Action=="close")||r.Phase=="closed"&&q.Action!="close"{return errors.New("unexpected receipt phase")}
 if g.Last!=nil&&r.Confirmed<g.Last.Confirmed{return errors.New("usage regression; recovery required")}
 g.Last=&r;g.Observed=now.Unix();g.HealthEpoch=0
 if n:=l.Node(q.Grant.Node);n!=nil&&n.Ready(now){g.HealthEpoch=n.HealthEpoch}
 if r.Phase=="closed"{g.State="closed";g.Charged=ChargedGB(r)}else{g.State="active"}
 a.Revision++
 return l.Validate()
}
// Feed is the coordinator publication boundary. A fresh signed grant
// receipt in the current health epoch is required after any outage.
func(l *Ledger) Feed(account,platform string,now time.Time)([]byte,error){
 a:=l.Account(account);if a==nil{return nil,errors.New("account not found")};if a.Legacy!=nil{return nil,errors.New("legacy subscription requires combined authority")}
 return l.visibleRemoteFeed(a,platform,now)
}
func(l *Ledger) visibleRemoteFeed(a *Account,platform string,now time.Time)([]byte,error){
 visible:=*a;visible.Grants=nil
 for _,g:=range a.Grants{if n:=l.Node(g.Grant.Node);n!=nil&&n.Ready(now)&&g.HealthEpoch==n.HealthEpoch{visible.Grants=append(visible.Grants,g)}}
 return visible.feed(platform,now,true)
}
func (a Account) Feed(platform string,now time.Time)([]byte,error){if a.Legacy!=nil{return nil,errors.New("legacy subscription requires combined authority")};return a.feed(platform,now,false)}
func (a Account) feed(platform string,now time.Time,allowEmpty bool)([]byte,error){
 if a.Revoked||a.Expires<=now.Unix(){return nil,errors.New("account stopped")}
 if platform!="android"&&platform!="windows"{return nil,errors.New("invalid platform")}
 f:=federation.Feed{Version:1,Name:a.Name,Items:[]federation.Item{}}
 seen:=map[string]bool{}
 ordered:=append([]Allocation(nil),a.Grants...);sort.Slice(ordered,func(i,j int)bool{return ordered[i].Grant.Node<ordered[j].Grant.Node})
 for _,g:=range ordered{
  if g.State!="active"||g.Last==nil||g.Last.Confirmed>=g.Grant.GB*GiB{continue}
  // A stale local node still has only its reserved quota; do not publish
  // stale credentials after a long outage.
  if g.Observed>now.Unix()||now.Unix()-g.Observed>int64((30*time.Minute)/time.Second){continue}
  src:=g.Last.Android;if platform=="windows"{src=g.Last.Windows};if src==nil{continue}
  for _,p:=range src.Items{
   id:="node:"+Derived(g.Grant.Node+"/"+p.ID)
   if seen[id]{return nil,errors.New("duplicate node profile")};seen[id]=true
   f.Items=append(f.Items,federation.Item{ID:id,Link:p.Link})
   if len(f.Items)>federation.MaxItems{return nil,errors.New("feed item limit")}
  }
 }
 if len(f.Items)==0&&!allowEmpty{return nil,errors.New("no available paths")}
 b,e:=json.Marshal(f);if len(b)>federation.MaxFeed{return nil,errors.New("feed size limit")};return b,e
}
type Status struct{
 Version int `json:"version"`
 Server string `json:"server_id"`
 Account string `json:"account_id"`
 Period string `json:"period_id"`
 State string `json:"account_status"`
 Expires string `json:"expires_at"`
 Limit int64 `json:"limit_bytes"`
 Used int64 `json:"used_bytes"`
 Meter string `json:"metering_status"`
 Sampled *string `json:"sampled_at"`
 Generated string `json:"generated_at"`
 Revision int64 `json:"revision"`
}
func (a Account) Status(controller string,now time.Time)Status{
 state:="active";if a.Revoked||a.Expires<=now.Unix(){state="expired"}else if a.Confirmed()>=a.QuotaGB*GiB{state="limit_reached"}
 if a.Legacy!=nil{controller=a.Legacy.Server}
 return Status{1,controller,a.ID,a.Period,state,time.Unix(a.Expires,0).UTC().Format(time.RFC3339),a.QuotaGB*GiB,a.Confirmed(),"partial",nil,now.UTC().Format(time.RFC3339),a.Revision}
}
func (a Account) Summary()string{return fmt.Sprintf("%s %s: %d GiB total, %d GiB reserved/charged, %d GiB assignable, %d bytes confirmed, %d pending",a.ID,a.Name,a.QuotaGB,a.ReservedGB(),a.AvailableGB(),a.Confirmed(),a.Pending())}
