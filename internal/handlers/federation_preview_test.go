package handlers

import (
 "crypto/ed25519"
 "crypto/rand"
 "os"
 "strings"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/geocountry"
)

func TestFederationAccountPolicy(t *testing.T) {
 a,p:=strings.Repeat("a",32),strings.Repeat("b",32)
 u:=config.UserConfig{Username:"fixture",AccountID:a,PeriodID:p}
 c:=&config.Config{ServerID:strings.Repeat("c",32),Users:[]config.UserConfig{u}}
 if _,e:=FederationAccount(c,a,p);e!=nil{t.Fatal(e)}
 for _,change:=range []func(*config.UserConfig){
  func(u *config.UserConfig){u.QuotaGB=50},func(u *config.UserConfig){u.ExpiresAt="2099-01-01T00:00:00Z"},
  func(u *config.UserConfig){u.Donation=true},func(u *config.UserConfig){u.SQLiteMeter=&config.SQLiteBinding{}},
 } {
  c.Users[0]=u;change(&c.Users[0]);if _,e:=FederationAccount(c,a,p);e==nil{t.Fatal("ineligible account accepted")}
 }
 c.Users[0]=u;if _,e:=FederationAccount(c,a,strings.Repeat("d",32));e==nil{t.Fatal("wrong period accepted")}
 c.Users=append(c.Users,u);if _,e:=FederationAccount(c,a,p);e==nil{t.Fatal("ambiguous account accepted")}
 c.Users=nil;if _,e:=FederationAccount(c,a,p);e==nil{t.Fatal("removed account accepted")}
}

func TestFederationActualClientFeed(t *testing.T) {
 c,path:=twentyProfileSubscriptionFixture(t);addManagedSubscriptionFixture(t,c)
 c.ServerID=strings.Repeat("c",32)
 c.Users[0].AccountID=strings.Repeat("a",32);c.Users[0].PeriodID=strings.Repeat("b",32)
 u:=c.Users[0]
 if e:=geocountry.Save(c.Path(),geocountry.State{Version:1,ServerID:c.ServerID,Country:"DE",Source:"manual"});e!=nil{t.Fatal(e)}
 before,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 now:=time.Now().UTC()
 s,e:=FederationSnapshot(c,u.AccountID,u.PeriodID,now);if e!=nil{t.Fatal(e)}
 if s.Country!="DE"||len(s.Android.Items)!=24||len(s.Windows.Items)!=24{t.Fatalf("incorrect actual feed shape: %d %d %s",len(s.Android.Items),len(s.Windows.Items),s.Country)}
 pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 raw,e:=federation.Sign(s,priv);if e!=nil{t.Fatal(e)}
 got,e:=federation.Verify(raw,federation.Member{NodeID:s.NodeID,AccountID:s.AccountID,PeriodID:s.PeriodID,PublicKey:pub},now);if e!=nil{t.Fatal(e)}
 local:=federation.Feed{Version:1,Name:"parent",Items:[]federation.Item{}}
 for _,platform:=range []string{"android","windows"}{
  data,e:=federation.Combine(local,[]federation.Snapshot{got},platform,strings.Repeat("d",32));if e!=nil{t.Fatal(e)}
  f,e:=federation.DecodeFeed(data);if e!=nil||len(f.Items)!=24{t.Fatal("invalid combined feed")}
  original:=s.Android;if platform=="windows"{original=s.Windows}
  for i,item:=range f.Items{if item.Link!=original.Items[i].Link{t.Fatal("raw connection link lost")}}
 }
 after,e:=os.ReadFile(path);if e!=nil||string(before)!=string(after){t.Fatal("preview modified stored configuration")}
}
