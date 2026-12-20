package federation

import (
 "crypto/ed25519"
 "crypto/rand"
 "encoding/json"
 "strings"
 "testing"
 "time"
)
func synthetic(id string,now time.Time)Snapshot{f:=Feed{Version:1,Name:"sample",Items:[]Item{{"same-id","vless://synthetic@node.invalid:443#Example"}}};return Snapshot{Version:1,NodeID:strings.Repeat(id,32),AccountID:strings.Repeat("a",32),PeriodID:strings.Repeat("b",32),Country:"DE",Issued:now,Unlimited:true,Android:f,Windows:f}}
func TestSignedNodeBindingAndTampering(t *testing.T){
 now:=time.Now().UTC();s:=synthetic("1",now);pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)};m:=Member{NodeID:s.NodeID,AccountID:s.AccountID,PeriodID:s.PeriodID,PublicKey:pub,SnapshotFile:"fixture"};b,e:=Sign(s,priv);if e!=nil{t.Fatal(e)}
 if _,e=Verify(b,m,now);e!=nil{t.Fatal(e)}
 for _,mut:=range []func(*Member){func(m *Member){m.NodeID=strings.Repeat("2",32)},func(m *Member){m.AccountID=strings.Repeat("c",32)},func(m *Member){m.PeriodID=strings.Repeat("d",32)},func(m *Member){m.PublicKey=make([]byte,32)}}{copy:=m;mut(&copy);if _,e=Verify(b,copy,now);e==nil{t.Fatal("wrong binding accepted")}}
 if _,e=Verify(b,m,now.Add(MaxAge+time.Second));e==nil{t.Fatal("stale snapshot accepted")};if _,e=Verify(b,m,now.Add(-2*time.Minute));e==nil{t.Fatal("future snapshot accepted")}
 var env Envelope;_ = json.Unmarshal(b,&env);env.Payload[0]^=1;b,_=json.Marshal(env);if _,e=Verify(b,m,now);e==nil{t.Fatal("tampering accepted")}
 s.Unlimited=false;if _,e=Sign(s,priv);e==nil{t.Fatal("finite account included")}
}
func TestMultiNodeStableIdentityNoLoss(t *testing.T){
 now:=time.Now().UTC();a,b:=synthetic("1",now),synthetic("2",now);b.Country="PL";b.Windows.Items=[]Item{{"same-id","ss://synthetic@node.invalid:443#Poland"}}
 local:=Feed{Version:1,Name:"parent",Items:[]Item{{"same-id","vless://synthetic@parent.invalid:443#Parent"}}}
 out,e:=Combine(local,[]Snapshot{a,b},"windows",strings.Repeat("3",32));if e!=nil{t.Fatal(e)};f,e:=DecodeFeed(out);if e!=nil||len(f.Items)!=3{t.Fatal("missing paths")};if f.Items[0]!=local.Items[0]||f.Items[1].ID==f.Items[2].ID||f.Items[1].ID==local.Items[0].ID||f.Items[2].Link!=b.Windows.Items[0].Link{t.Fatal("identity or raw link changed")}
 reordered,e:=Combine(local,[]Snapshot{b,a},"windows",strings.Repeat("3",32));if e!=nil{t.Fatal(e)};g,_:=DecodeFeed(reordered);if f.Items[1]!=g.Items[2]||f.Items[2]!=g.Items[1]{t.Fatal("reordering changed node IDs")}
 if _,e=Combine(local,[]Snapshot{a,a},"windows","parent");e==nil{t.Fatal("duplicate node accepted")};if _,e=Combine(local,[]Snapshot{a},"windows",a.NodeID);e==nil{t.Fatal("self node accepted")}
 local.Items=make([]Item,MaxItems);for i:=range local.Items{local.Items[i]=Item{ID:time.Unix(int64(i),0).Format(time.RFC3339),Link:"ss://fixture"}};if _,e=Combine(local,[]Snapshot{a},"android","local");e==nil{t.Fatal("oversized feed accepted")}
}
