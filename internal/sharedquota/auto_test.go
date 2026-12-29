package sharedquota

import("crypto/ed25519";"crypto/rand";"strings";"testing";"time";"github.com/msVPNco/rovunet-panel/internal/federation")

func TestSharedQuotaAutoConservative(t *testing.T){
 now:=time.Now();l:=Ledger{Version:1,Controller:ID()}
 for i:=0;i<2;i++{pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)};if e=l.AddNode(Node{ID:ID(),Host:"example.test",Port:22,SSHKey:"key",KnownHosts:"hosts",PublicKey:pub});e!=nil{t.Fatal(e)}}
 id,e:=l.Create("account",10,now.Add(time.Hour));if e!=nil{t.Fatal(e)}
 a:=l.Account(id);nodes:=[]string{l.Nodes[0].ID,l.Nodes[1].ID}
 if e=l.SetAuto(id,&AutoPolicy{Nodes:nodes,ChunkGB:4});e!=nil{t.Fatal(e)}
 if e=l.Rebalance(now);e!=nil{t.Fatal(e)}
 if a.ReservedGB()!=8||a.AvailableGB()!=2||len(a.Grants)!=2{t.Fatal("initial allocation")}
 if e=l.Rebalance(now);e!=nil||len(a.Grants)!=2||a.ReservedGB()!=8{t.Fatal("offline grants duplicated")}
 q,e:=l.Request(id,a.Grants[0].Grant.ID,now);if e!=nil{t.Fatal(e)}
 r:=Report{Version:1,Nonce:q.Nonce,Grant:q.Grant,Phase:"active",Confirmed:4*GiB}
 if e=l.Apply(q,r,now);e!=nil{t.Fatal(e)}
 if e=l.Rebalance(now);e!=nil||a.Grants[0].State!="closing"||a.ReservedGB()!=8{t.Fatal("released without final receipt")}
 q,e=l.Request(id,a.Grants[0].Grant.ID,now);if e!=nil{t.Fatal(e)}
 r.Nonce=q.Nonce;r.Phase="closed"
 if e=l.Apply(q,r,now);e!=nil{t.Fatal(e)}
 if e=l.Rebalance(now);e!=nil||len(a.Grants)!=3||a.ReservedGB()!=10||a.AvailableGB()!=0{t.Fatal("quota conservation")}
 if e=l.Rebalance(now.Add(2*time.Hour));e!=nil||len(a.Grants)!=3{t.Fatal("expired auto allocation")}
}

func TestSharedQuotaFeedFreshObservation(t *testing.T){
 now:=time.Now().Truncate(time.Second)
 g:=Allocation{Grant:Grant{Node:ID(),GB:1},State:"active",Last:&Report{Android:&federation.Feed{Version:1,Name:"test",Items:[]federation.Item{{ID:"fixture",Link:"vless://synthetic@node.invalid:443#DE"}}}}}
 a:=Account{Name:"test",Expires:now.Add(time.Hour).Unix(),Grants:[]Allocation{g}}
 for _,observed:=range []time.Time{now.Add(time.Second),now.Add(-31*time.Minute)}{
  a.Grants[0].Observed=observed.Unix();if _,e:=a.Feed("android",now);e==nil{t.Fatal("stale or future observation exposed credentials")}
 }
 a.Grants[0].Observed=now.Unix();if _,e:=a.Feed("android",now);e!=nil{t.Fatal(e)}
}


// A previously issued coordinator URL remains valid when a newly enrolled
// node gets a grant. Pending/offline grants are never published or reclaimed.
func TestSharedQuotaFollowEnrolledNodes(t *testing.T){
 now:=time.Now().Truncate(time.Second)
 l:=Ledger{Version:1,Controller:ID()}
 add:=func()string{
  t.Helper()
  pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
  id:=ID();if e=l.AddNode(Node{ID:id,Host:"example.test",Port:22,SSHKey:"key",KnownHosts:"hosts",PublicKey:pub});e!=nil{t.Fatal(e)};return id
 }
 id,e:=l.Create("account",5,now.Add(time.Hour));if e!=nil{t.Fatal(e)}
 if e=l.SetAuto(id,&AutoPolicy{AllNodes:true,ChunkGB:2});e!=nil{t.Fatal(e)}
 if e=l.Rebalance(now);e!=nil{t.Fatal(e)}
 a:=l.Account(id);token,period,expires:=a.Token,a.Period,a.Expires
 first:=add()
 fixed,e:=l.Create("manual",5,now.Add(time.Hour));if e!=nil{t.Fatal(e)}
 if e=l.SetAuto(fixed,&AutoPolicy{Nodes:[]string{first},ChunkGB:2});e!=nil{t.Fatal(e)}
 if e=l.SetAuto(id,&AutoPolicy{AllNodes:true,Nodes:[]string{first},ChunkGB:2});e==nil{t.Fatal("ambiguous policy accepted")}
 a=l.Account(id)
 if e=l.Rebalance(now);e!=nil||len(a.Grants)!=1||a.ReservedGB()!=2{t.Fatal("initial allocation",e)}
 if _,e=a.Feed("android",now);e==nil{t.Fatal("published pending grant")}
 publish:=func(i int,country string,used int64){
  t.Helper()
  q,e:=l.Request(id,a.Grants[i].Grant.ID,now);if e!=nil{t.Fatal(e)}
  f:=federation.Feed{Version:1,Name:"test",Items:[]federation.Item{{ID:"vless",Link:"vless://synthetic@node.invalid:443#"+country}}}
  if e=l.Apply(q,Report{Version:1,Nonce:q.Nonce,Grant:q.Grant,Phase:"active",Confirmed:used,Country:country,Android:&f,Windows:&f},now);e!=nil{t.Fatal(e)}
 }
 publish(0,"US",GiB)
 second:=add()
 if e=l.Rebalance(now);e!=nil||len(a.Grants)!=2||a.Grants[1].Grant.Node!=second||a.ReservedGB()!=4{t.Fatal("new node not reserved",e)}
 for _,platform:=range []string{"android","windows"}{
  b,e:=a.Feed(platform,now);if e!=nil||!strings.Contains(string(b),"#US")||strings.Contains(string(b),"#DE"){t.Fatal("pending node published",e)}
 }
 publish(1,"DE",0)
 for _,platform:=range []string{"android","windows"}{
  b,e:=a.Feed(platform,now);if e!=nil||!strings.Contains(string(b),"#US")||!strings.Contains(string(b),"#DE"){t.Fatal("same feed missing country",e)}
 }
 third:=add();_ = add()
 if e=l.Rebalance(now);e!=nil||len(a.Grants)!=3||a.Grants[2].Grant.Node!=third||a.ReservedGB()!=5||a.AvailableGB()!=0{t.Fatal("quota not conserved",e)}
 if e=l.Rebalance(now.Add(time.Minute));e!=nil||len(a.Grants)!=3||a.ReservedGB()!=5{t.Fatal("offline reservation reused",e)}
 if a.ID!=id||a.Token!=token||a.Period!=period||a.Expires!=expires||a.Confirmed()!=GiB{t.Fatal("account identity, expiry or usage changed")}
 if f:=l.Account(fixed);len(f.Grants)!=1||f.Grants[0].Grant.Node!=first{t.Fatal("fixed policy changed")}
 if e=l.Revoke(id);e!=nil{t.Fatal(e)}
 if e=l.Rebalance(now);e!=nil||len(a.Grants)!=3||a.ReservedGB()!=5{t.Fatal("revocation reclaimed unconfirmed reserve",e)}
}

func TestSharedQuotaCoordinatorHealthGate(t *testing.T){
 now:=time.Now().Truncate(time.Second)
 l:=Ledger{Version:1,Controller:ID()}
 add:=func()string{t.Helper();pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)};id:=ID();if e=l.AddNode(Node{ID:id,Host:"example.test",Port:22,SSHKey:"key",KnownHosts:"hosts",PublicKey:pub});e!=nil{t.Fatal(e)};return id}
 good,bad:=add(),add()
 id,e:=l.Create("account",8,now.Add(time.Hour));if e!=nil{t.Fatal(e)}
 if e=l.SetAuto(id,&AutoPolicy{AllNodes:true,ChunkGB:2});e!=nil{t.Fatal(e)}
 if e=l.RecordHealth(good,true,now);e!=nil{t.Fatal(e)}
 if e=l.RebalanceReady(now);e!=nil{t.Fatal(e)}
 a:=l.Account(id);if len(a.Grants)!=1||a.Grants[0].Grant.Node!=good||a.ReservedGB()!=2{t.Fatal("unverified node reserved credit")}
 q,e:=l.Request(id,a.Grants[0].Grant.ID,now);if e!=nil{t.Fatal(e)}
 f:=federation.Feed{Version:1,Name:"test",Items:[]federation.Item{{ID:"fixture",Link:"vless://synthetic@node.invalid:443#DE"}}}
 if e=l.Apply(q,Report{Version:1,Nonce:q.Nonce,Grant:q.Grant,Phase:"active",Confirmed:GiB,Country:"DE",Android:&f,Windows:&f},now);e!=nil{t.Fatal(e)}
 check:=func(at time.Time,want int){t.Helper();raw,e:=l.Feed(id,"android",at);if e!=nil{t.Fatal(e)};feed,e:=federation.DecodeFeed(raw);if e!=nil||len(feed.Items)!=want{t.Fatal("unexpected valid feed",e)}}
 check(now,1);later:=now.Add(NodeHealthTTL+time.Second);check(later,0)
 if e=l.RecordHealth(good,true,later);e!=nil{t.Fatal(e)};check(later,0)
 if e=l.RecordHealth(bad,false,later);e!=nil{t.Fatal(e)}
 if e=l.RebalanceReady(later);e!=nil||a.ReservedGB()!=2||a.Confirmed()!=GiB{t.Fatal("stale receipt reclaimed budget",e)}
 if e=l.Retire(good);e!=nil{t.Fatal(e)};check(later,0)
 if a.Grants[0].State!="closing"||a.ReservedGB()!=2{t.Fatal("removed node lost escrow")}
 if e=l.RecordHealth(good,true,later);e==nil{t.Fatal("retired identity accepted readiness")}
 if e=l.RebalanceReady(later);e!=nil||len(a.Grants)!=1{t.Fatal("retired node reallocated credit",e)}
}
