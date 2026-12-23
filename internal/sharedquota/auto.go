package sharedquota

import("errors";"time")

// AutoPolicy is opt-in. It never reclaims unconfirmed reservations, even
// when a node has gone offline. Order is the administrator's preference.
type AutoPolicy struct {
 Nodes []string `json:"nodes"`
 // AllNodes follows future enrolled nodes. Explicit lists remain fixed.
 AllNodes bool `json:"all_nodes,omitempty"`
 ChunkGB int64 `json:"chunk_gb"`
}
func(l *Ledger) SetAuto(account string,policy *AutoPolicy)error{
 a:=l.Account(account);if a==nil{return errors.New("account not found")};if a.Legacy!=nil{return errors.New("legacy account requires coordinated policy change")}
 old:=a.Auto;a.Auto=policy
 if e:=l.Validate();e!=nil{a.Auto=old;return e}
 a.Revision++;return nil
}
func(l *Ledger) Rebalance(now time.Time)error{return l.rebalance(now,false,nil)}
// The live coordinator never assigns new budget to unverified or unhealthy
// nodes. Previously allocated budget still requires signed final closure.
func(l *Ledger) RebalanceReady(now time.Time)error{return l.rebalance(now,true,nil)}
// RebalanceReadyExcept preserves all existing escrow when local quota
// observation failed; only previously verified accounts can get new credit.
func(l *Ledger) RebalanceReadyExcept(now time.Time,blocked map[string]bool)error{return l.rebalance(now,true,blocked)}
func(l *Ledger) rebalance(now time.Time,requireReady bool,blocked map[string]bool)error{
 if e:=l.Validate();e!=nil{return e}
 for i:=range l.Accounts{
  a:=&l.Accounts[i];if blocked[a.ID]||a.Auto==nil||a.Revoked||(a.Legacy!=nil&&!a.Legacy.Ready)||a.Expires<=now.Unix(){continue}
  nodes:=a.Auto.Nodes
  if a.Auto.AllNodes{
   nodes=make([]string,0,len(l.Nodes));for _,n:=range l.Nodes{nodes=append(nodes,n.ID)}
  }
  for _,node:=range nodes{
   occupied:=false
   for j:=range a.Grants{
    g:=&a.Grants[j]
    if g.Grant.Node!=node||g.State=="closed"{continue}
    occupied=true
    // Close only a confirmed exhausted grant; its whole reservation stays
    // charged/reserved until signed final closure is received.
    if g.State=="active"&&g.Last!=nil&&g.Last.Pending==0&&g.Last.Confirmed==g.Grant.GB*GiB{
     if e:=l.Release(a.ID,g.Grant.ID);e!=nil{return e}
    }
   }
   if occupied||(a.Legacy!=nil&&a.Legacy.Server==node)||l.Node(node).Retired||a.AvailableGB()<1||len(a.Grants)>=256{continue}
   if requireReady&&!l.Node(node).Ready(now){continue}
   gb:=a.Auto.ChunkGB;if gb>a.AvailableGB(){gb=a.AvailableGB()}
   if _,e:=l.Allocate(a.ID,node,gb,now);e!=nil{return e}
  }
 }
 return l.Validate()
}
