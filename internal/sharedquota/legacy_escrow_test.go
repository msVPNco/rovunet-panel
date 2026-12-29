package sharedquota

import (
 "crypto/ed25519"
 "crypto/rand"
 "encoding/json"
 "strings"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/federation"
)
func TestSharedQuotaLegacyEscrowLifecycle(t *testing.T){
 now:=time.Now().Truncate(time.Second)
 l:=Ledger{Version:1,Controller:ID()}
 add:=func()string{t.Helper();pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)};id:=ID();if e=l.AddNode(Node{ID:id,Host:"node.invalid",Port:22,SSHKey:"key",KnownHosts:"pin",PublicKey:pub});e!=nil{t.Fatal(e)};return id}
 good,bad:=add(),add()
 if e:=l.RecordHealth(good,true,now);e!=nil{t.Fatal(e)}
 s:=LegacyStage{Account:ID(),Token:ID(),Period:ID(),Name:"existing",Server:ID(),Store:ID(),Operation:ID(),ConfigSHA:strings.Repeat("a",64),TotalGB:5,LocalGB:3,Expires:now.Add(time.Hour).Unix(),Confirmed:GiB+500,Sequence:12}
 if e:=l.StageLegacy(s,now);e!=nil{t.Fatal(e)}
 if e:=l.StageLegacy(s,now);e!=nil||len(l.Accounts)!=1{t.Fatal("stage replay duplicated account",e)}
 a:=l.Account(s.Account)
 if a.Token!=s.Token||a.Period!=s.Period||a.Confirmed()!=s.Confirmed||a.ReservedGB()!=5||a.AvailableGB()!=0{t.Fatal("stage did not hold full authority")}
 if _,e:=l.Allocate(s.Account,good,1,now);e==nil{t.Fatal("unconfirmed partition opened remote grant")}
 if e:=l.SetAuto(s.Account,&AutoPolicy{AllNodes:true,ChunkGB:1});e==nil{t.Fatal("staged account got normal policy")}
 if e:=l.Revoke(s.Account);e==nil{t.Fatal("legacy account revoked without local closure")}
 if e:=l.Renew(s.Account,5,now.Add(3*time.Hour),now.Add(2*time.Hour));e==nil{t.Fatal("legacy account renewed without local closure")}
 if e:=l.FinalizeLegacyCutover(s.Account,s.Operation,strings.Repeat("b",64),50,now);e==nil{t.Fatal("activated before local partition")}
 if _,e:=l.Feed(s.Account,"android",now);e==nil{t.Fatal("staged token exposed remote feed")}
 if _,e:=l.LegacyRemoteFeed(s.Account,"android",now);e==nil{t.Fatal("staged remote component exposed")}
 p:=LocalPartitionProof{Account:s.Account,Period:s.Period,Server:s.Server,Store:s.Store,Operation:s.Operation,Limit:s.LocalGB*GiB,Confirmed:s.Confirmed,Sequence:s.Sequence+1,Expires:s.Expires}
 wrong:=p;wrong.Limit=2*GiB;if e:=l.RecordLegacyPartition(wrong);e==nil{t.Fatal("wrong cap accepted")}
 wrong=p;wrong.Operation=ID();if e:=l.RecordLegacyPartition(wrong);e==nil{t.Fatal("wrong operation accepted")}
 if e:=l.RecordLegacyPartition(p);e!=nil{t.Fatal(e)}
 if a.ReservedGB()!=5||a.AvailableGB()!=0||!a.Legacy.Partitioned||a.Legacy.Ready{t.Fatal("DB proof alone released budget")}
 if e:=l.RebalanceReady(now);e!=nil||len(a.Grants)!=0{t.Fatal("allocation before publication",e)}
 if e:=l.FinalizeLegacyCutover(s.Account,s.Operation,s.ConfigSHA,50,now);e==nil{t.Fatal("old config accepted")}
 // The digest here stands for synthetic verified publication; actual runtime
 // and combined feed verification are separate requirements of the caller.
 after:=strings.Repeat("b",64)
 if e:=l.FinalizeLegacyCutover(s.Account,s.Operation,after,50,now);e!=nil{t.Fatal(e)}
 if a.ReservedGB()!=3||a.AvailableGB()!=2||a.Auto==nil||!a.Auto.AllNodes||a.Revision<=50{t.Fatal("wrong local escrow after cutover")}
 pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 if e=l.AddNode(Node{ID:s.Server,Host:"local.invalid",Port:22,SSHKey:"key",KnownHosts:"pin",PublicKey:pub});e!=nil{t.Fatal(e)}
 if e=l.RecordHealth(s.Server,true,now);e!=nil{t.Fatal(e)}
 if _,e=l.Allocate(s.Account,s.Server,1,now);e==nil{t.Fatal("local VPS got its own remote grant")}
 if e:=l.RebalanceReady(now);e!=nil||len(a.Grants)!=1||a.ReservedGB()!=4||a.Grants[0].Grant.Node!=good{t.Fatal("wrong health-gated allocation",e)}
 if _,e:=l.Allocate(s.Account,bad,2,now);e==nil{t.Fatal("global budget overspent")}
 q,e:=l.Request(s.Account,a.Grants[0].Grant.ID,now);if e!=nil{t.Fatal(e)}
 f:=federation.Feed{Version:1,Name:"test",Items:[]federation.Item{{ID:"fixture",Link:"vless://synthetic@node.invalid:443#DE"}}}
 if e=l.Apply(q,Report{Version:1,Nonce:q.Nonce,Grant:q.Grant,Phase:"active",Confirmed:123,Country:"DE",Android:&f,Windows:&f},now);e!=nil{t.Fatal(e)}
 local:=federation.Feed{Version:1,Name:s.Name,Items:[]federation.Item{{ID:"fixture",Link:"vless://local@local.invalid:443#US"}}}
 for _,platform:=range []string{"android","windows"}{
  combined,e:=l.LegacyCombinedFeed(s.Account,platform,local,now);if e!=nil{t.Fatal(e)}
  result,e:=federation.DecodeFeed(combined);if e!=nil||len(result.Items)!=2||result.Items[0]!=local.Items[0]||!strings.HasSuffix(result.Items[1].Link,"#DE"){t.Fatal("combined feed changed local identity or omitted remote",e)}
  if b,e:=l.LegacyRemoteFeed(s.Account,platform,now);e!=nil||!strings.Contains(string(b),"#DE"){t.Fatal("missing remote component",e)}
  if _,e:=l.Feed(s.Account,platform,now);e==nil{t.Fatal("ordinary remote-only feed exposed")}
 }
 if e=l.Retire(good);e!=nil{t.Fatal(e)}
 raw,e:=l.LegacyRemoteFeed(s.Account,"android",now);if e!=nil||strings.Contains(string(raw),"#DE")||a.ReservedGB()!=4{t.Fatal("retirement incorrectly released credit",e)}
 combined,e:=l.LegacyCombinedFeed(s.Account,"android",local,now);if e!=nil{t.Fatal(e)}
 result,e:=federation.DecodeFeed(combined);if e!=nil||len(result.Items)!=1||result.Items[0]!=local.Items[0]{t.Fatal("retire changed local path",e)}
 oldStatus,e:=l.LegacyCombinedStatus(s.Account,now);if e!=nil||oldStatus.Revision<=50{t.Fatal("old status revision lost",e)}
 p.Sequence++;p.Confirmed+=21;p.Pending=7
 if e=l.RecordLegacyPartition(p);e!=nil{t.Fatal(e)}
 if a.Confirmed()!=s.Confirmed+21+123||a.Pending()!=7||a.Status(l.Controller,now).Server!=s.Server{t.Fatal("local and remote status not combined")}
 newStatus,e:=l.LegacyCombinedStatus(s.Account,now);if e!=nil||newStatus.Used<=oldStatus.Used||newStatus.Revision<=oldStatus.Revision||newStatus.Limit!=5*GiB{t.Fatal("combined status regressed",e)}
 p.Confirmed--;p.Sequence++;if e=l.RecordLegacyPartition(p);e==nil{t.Fatal("local usage regression accepted")}
 b,e:=json.Marshal(&l);if e!=nil{t.Fatal(e)};var loaded Ledger
 if Strict(b,&loaded)!=nil||loaded.Validate()!=nil||loaded.Account(s.Account).ReservedGB()!=4||loaded.Account(s.Account).Token!=s.Token{t.Fatal("durable ledger lost identity or reservation")}
}
