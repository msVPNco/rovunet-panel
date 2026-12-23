package sharedquota

import (
 "encoding/hex"
 "encoding/json"
 "math"
 "errors"
 "strings"
 "time"
 "unicode"

 "github.com/msVPNco/rovunet-panel/internal/federation"
)

// LegacyStage binds the existing local account to the coordinator without
// opening any remote budget. It is not a request to create new credentials.
type LegacyStage struct {
 Account,Token,Name,Period,Server,Store,Operation,ConfigSHA string
 TotalGB,LocalGB,Expires,Confirmed,Sequence int64
}
type LegacyEscrow struct {
 Operation string `json:"operation"`
 Server string `json:"server"`
 Store string `json:"store"`
 BeforeSHA string `json:"before_sha"`
 PublishedSHA string `json:"published_sha,omitempty"`
 PriorRevision int64 `json:"prior_revision,omitempty"`
 LocalGB int64 `json:"local_gb"`
 InitialConfirmed int64 `json:"initial_confirmed"`
 InitialSequence int64 `json:"initial_sequence"`
 Confirmed int64 `json:"confirmed"`
 Pending int64 `json:"pending"`
 Sequence int64 `json:"sequence"`
 Partitioned bool `json:"partitioned"`
 Ready bool `json:"ready"`
}
// LocalPartitionProof is assembled only from the actual local SQLite store,
// using the exact operation from the durable cutover journal. It is not a
// remote grant receipt or evidence of an installed/running front.
type LocalPartitionProof struct {
 Account,Period,Server,Store,Operation string
 Limit,Confirmed,Pending,Sequence,Expires int64
}
func validLegacySHA(s string)bool{b,e:=hex.DecodeString(s);return e==nil&&len(b)==32&&len(s)==64&&strings.ToLower(s)==s}
func validateLegacyEscrow(a Account)error{
 x:=a.Legacy
 if x==nil{return nil}
 if !federation.ID(x.Operation)||!federation.ID(x.Server)||!federation.ID(x.Store)||!validLegacySHA(x.BeforeSHA)||x.LocalGB<1||x.LocalGB>=a.QuotaGB||x.InitialConfirmed<0||x.InitialSequence<0||x.Sequence<x.InitialSequence||x.Confirmed<x.InitialConfirmed||x.Confirmed>x.LocalGB*GiB||x.Pending<0||x.Pending>x.LocalGB*GiB-x.Confirmed||len(a.History)!=0{return errors.New("invalid local escrow")}
 if !x.Partitioned&&(x.Ready||x.Sequence!=x.InitialSequence||x.Confirmed!=x.InitialConfirmed||x.Pending!=0){return errors.New("unproven local partition")}
 if x.Partitioned&&x.Sequence<=x.InitialSequence{return errors.New("missing partition sequence")}
 if x.Ready{
  if !x.Partitioned||!validLegacySHA(x.PublishedSHA)||x.PublishedSHA==x.BeforeSHA||x.PriorRevision<1||a.Revision<=x.PriorRevision||a.Auto==nil||!a.Auto.AllNodes{return errors.New("local cutover not confirmed")}
 }else if x.PriorRevision!=0||x.PublishedSHA!=""||a.Auto!=nil||len(a.Grants)!=0||a.Revoked{return errors.New("incomplete legacy cutover cannot have remote authority")}
 return nil
}
func (l *Ledger) StageLegacy(s LegacyStage,now time.Time)error{
 if !federation.ID(s.Account)||!federation.ID(s.Token)||!federation.ID(s.Period)||s.Account==s.Token||s.Account==s.Period||s.Token==s.Period||strings.TrimSpace(s.Name)!=s.Name||strings.IndexFunc(s.Name,unicode.IsControl)>=0||s.Expires<=now.Unix(){return errors.New("invalid existing account identity")}
 a:=Account{ID:s.Account,Token:s.Token,Name:s.Name,Period:s.Period,QuotaGB:s.TotalGB,Expires:s.Expires,Revision:1,Legacy:&LegacyEscrow{Operation:s.Operation,Server:s.Server,Store:s.Store,BeforeSHA:s.ConfigSHA,LocalGB:s.LocalGB,InitialConfirmed:s.Confirmed,InitialSequence:s.Sequence,Confirmed:s.Confirmed,Sequence:s.Sequence}}
 for _,old:=range l.Accounts{
  if old.ID==a.ID{
   if old.Legacy!=nil&&*old.Legacy==*a.Legacy&&old.Token==a.Token&&old.Name==a.Name&&old.Period==a.Period&&old.QuotaGB==a.QuotaGB&&old.Expires==a.Expires&&!old.Revoked&&len(old.Grants)==0&&old.Auto==nil{return l.Validate()}
   return errors.New("legacy account already has different authority")
  }
  if old.Token==a.Token||old.Period==a.Period||(old.Legacy!=nil&&old.Legacy.Operation==s.Operation){return errors.New("legacy identity or operation already reserved")}
 }
 l.Accounts=append(l.Accounts,a);if e:=l.Validate();e!=nil{l.Accounts=l.Accounts[:len(l.Accounts)-1];return e}
 return nil
}
// RecordLegacyPartition records the exact persisted SQLite cap and usage,
// but deliberately retains the FULL old reservation until runtime and
// subscription authority are proven. Repeat observations may advance usage,
// never reset it or reopen the old local cap.
func (l *Ledger) RecordLegacyPartition(p LocalPartitionProof)error{
 a:=l.Account(p.Account);if a==nil||a.Legacy==nil{return errors.New("legacy account not staged")}
 x:=a.Legacy
 if a.Period!=p.Period||a.Expires!=p.Expires||x.Server!=p.Server||x.Store!=p.Store||x.Operation!=p.Operation||p.Limit!=x.LocalGB*GiB||p.Sequence<=x.InitialSequence||p.Sequence<x.Sequence||p.Confirmed<x.Confirmed||p.Confirmed>p.Limit||p.Pending<0||p.Pending>p.Limit-p.Confirmed||(p.Sequence==x.Sequence&&(p.Confirmed!=x.Confirmed||p.Pending!=x.Pending)){return errors.New("local partition proof differs from staged identity or usage")}
 if x.Partitioned&&p.Sequence==x.Sequence{return nil}
 old:=*x;rev:=a.Revision
 x.Partitioned=true;x.Confirmed=p.Confirmed;x.Pending=p.Pending;x.Sequence=p.Sequence;a.Revision++
 if e:=l.Validate();e!=nil{*x=old;a.Revision=rev;return e};return nil
}
// FinalizeLegacyCutover is restricted to the future journal coordinator
// after exact config CAS, live native limit proof, and combined feed proof.
// No public CLI wires to it directly. The config digest identifies the
// reviewed publication; this function alone is NOT runtime proof.
func (l *Ledger) FinalizeLegacyCutover(account,operation,publishedSHA string,priorRevision int64,now time.Time)error{
 a:=l.Account(account);if a==nil||a.Legacy==nil{return errors.New("legacy account not staged")};x:=a.Legacy
 if !x.Partitioned||x.Operation!=operation||!validLegacySHA(publishedSHA)||publishedSHA==x.BeforeSHA||a.Expires<=now.Unix()||priorRevision<1||priorRevision>math.MaxInt64/2{return errors.New("legacy cutover not proven")}
 if x.Ready{if x.PublishedSHA!=publishedSHA||x.PriorRevision!=priorRevision{return errors.New("legacy publication changed")};return nil}
 old:=*x;rev:=a.Revision;policy:=a.Auto
 x.Ready=true;x.PublishedSHA=publishedSHA;x.PriorRevision=priorRevision;a.Auto=&AutoPolicy{AllNodes:true,ChunkGB:1};if a.Revision<priorRevision{a.Revision=priorRevision};a.Revision++
 if e:=l.Validate();e!=nil{*x=old;a.Revision=rev;a.Auto=policy;return e};return nil
}
// A dedicated future combined publisher may read the authenticated remote
// component. It must preserve the local items and the exact legacy URL.
// Ordinary coordinator Feed deliberately refuses legacy accounts.
func (l *Ledger) LegacyRemoteFeed(account,platform string,now time.Time)([]byte,error){
 a:=l.Account(account);if a==nil||a.Legacy==nil||!a.Legacy.Ready{return nil,errors.New("legacy cutover not ready")}
 return l.visibleRemoteFeed(a,platform,now)
}

// LegacyCombinedFeed retains exact local IDs and credentials and appends
// only the current authenticated remote component. The live caller must
// have inspected the local SQLite partition in the same resolved snapshot.
func(l *Ledger) LegacyCombinedFeed(account,platform string,local federation.Feed,now time.Time)([]byte,error){
 a:=l.Account(account)
 if a==nil||a.Legacy==nil||!a.Legacy.Ready||local.Name!=a.Name||local.Version!=1||(platform!="android"&&platform!="windows"){return nil,errors.New("combined subscription authority unavailable")}
 raw,e:=json.Marshal(local);if e!=nil{return nil,e}
 if _,e=federation.DecodeFeed(raw);e!=nil{return nil,e}
 f:=federation.Feed{Version:1,Name:a.Name,Items:[]federation.Item{}}
 if !a.Revoked&&a.Expires>now.Unix()&&a.Confirmed()<a.QuotaGB*GiB{
  if a.Legacy.Confirmed+a.Legacy.Pending<a.Legacy.LocalGB*GiB{f.Items=append(f.Items,local.Items...)}
  remote,e:=l.LegacyRemoteFeed(account,platform,now);if e!=nil{return nil,e}
  r,e:=federation.DecodeFeed(remote);if e!=nil{return nil,e}
  f.Items=append(f.Items,r.Items...)
 }
 b,e:=json.Marshal(f);if e!=nil{return nil,e}
 if _,e=federation.DecodeFeed(b);e!=nil{return nil,e}
 return b,nil
}
// The revision continues the old URL's revision floor and both authorities'
// monotonic counters. Even read-only local observations change the revision;
// recording that observation later cannot make the revision go backwards.
func(l *Ledger) LegacyCombinedStatus(account string,now time.Time)(Status,error){
 a:=l.Account(account)
 if a==nil||a.Legacy==nil||!a.Legacy.Ready{return Status{},errors.New("combined status authority unavailable")}
 delta:=a.Legacy.Sequence-a.Legacy.InitialSequence
 if delta<0||a.Revision>=math.MaxInt64-delta{return Status{},errors.New("combined status revision exhausted")}
 st:=a.Status(l.Controller,now);st.Revision=a.Revision+delta
 if st.State=="expired"{st.Revision++}
 return st,nil
}


func (l *Ledger) CancelLegacyStage(s LegacyStage)error{
 for i,a:=range l.Accounts{
  if a.ID!=s.Account{continue}
  x:=a.Legacy
  if x==nil||x.Partitioned||x.Ready||x.Operation!=s.Operation||x.BeforeSHA!=s.ConfigSHA||x.Server!=s.Server||x.Store!=s.Store||x.LocalGB!=s.LocalGB||x.InitialConfirmed!=s.Confirmed||x.InitialSequence!=s.Sequence||a.Token!=s.Token||a.Period!=s.Period||a.Name!=s.Name||a.QuotaGB!=s.TotalGB||a.Expires!=s.Expires||a.Revoked||len(a.Grants)!=0||a.Auto!=nil||a.AvailableGB()!=0{return errors.New("cannot cancel committed or foreign legacy stage")}
  next:=append([]Account(nil),l.Accounts[:i]...)
  next=append(next,l.Accounts[i+1:]...)
  old:=l.Accounts;l.Accounts=next
  if e:=l.Validate();e!=nil{l.Accounts=old;return e}
  return nil
 }
 for _,a:=range l.Accounts{if a.Token==s.Token||a.Period==s.Period||(a.Legacy!=nil&&a.Legacy.Operation==s.Operation){return errors.New("foreign coordinator identity conflicts with cancellation")}}
 return nil
}
