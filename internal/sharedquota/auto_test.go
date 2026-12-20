package sharedquota

import("crypto/ed25519";"crypto/rand";"testing";"time";"github.com/msVPNco/rovunet-panel/internal/federation")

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
