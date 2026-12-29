package cmd

import (
 "crypto/ed25519"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)
func TestSharedQuotaLegacyAuthorityCollision(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"manager");if e:=os.Mkdir(dir,0700);e!=nil{t.Fatal(e)}
 key,e:=newSeed(filepath.Join(dir,"manager.key"));if e!=nil{t.Fatal(e)}
 l:=&sharedquota.Ledger{Version:1,Controller:sharedquota.BindingID(key.Public().(ed25519.PublicKey))}
 id,e:=l.Create("shared",4,time.Now().Add(time.Hour));if e!=nil{t.Fatal(e)}
 token:=l.Account(id).Token;if e=saveManager(dir,l);e!=nil{t.Fatal(e)}
 path:=filepath.Join(t.TempDir(),"config.json");cfg:=config.Default()
 cfg.Users=[]config.UserConfig{{Username:"old",SubToken:strings.ToUpper(token)}}
 if e=cfg.SaveTo(path);e!=nil{t.Fatal(e)}
 h:=subscriptionHandlerWithLegacy(dir,path)
 request:=func(suffix string,want int){t.Helper();w:=httptest.NewRecorder();h.ServeHTTP(w,httptest.NewRequest("GET","/sub/"+token+suffix,nil));if w.Code!=want{t.Fatalf("authority expected %d got %d",want,w.Code)}}
 request(".json",404);request(".windows.status.json",404)
 cfg.Users=nil;cfg.Archived=[]config.ArchivedUser{{UserConfig:config.UserConfig{Username:"old",SubToken:token}}};if e=cfg.Save();e!=nil{t.Fatal(e)}
 request(".json",404)
 cfg.Archived=nil;if e=cfg.Save();e!=nil{t.Fatal(e)}
 request(".json",200);request(".status.json",200)
 if e=os.WriteFile(path,[]byte("corrupt"),0600);e!=nil{t.Fatal(e)}
 request(".json",503)
 if e=os.Remove(path);e!=nil{t.Fatal(e)}
 request(".status.json",503)
}
