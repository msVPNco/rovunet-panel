package transport

import (
 "bytes"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/msVPNco/rovunet-panel/internal/config"
)
func TestSharedQuotaManagedCaddyPublicationCAS(t *testing.T){
 dir:=t.TempDir()
 cfg:=sharedHTTPSConfig(t)
 if e:=cfg.SaveTo(filepath.Join(dir,"config.json"));e!=nil{t.Fatal(e)}
 path,validator:=filepath.Join(dir,"Caddyfile"),filepath.Join(dir,"validator")
 old,next:=[]byte("existing route\n"),[]byte("new route\n")
 if e:=os.WriteFile(path,old,0600);e!=nil{t.Fatal(e)}
 if e:=os.WriteFile(validator,[]byte("#!/bin/sh\nexit 0\n"),0755);e!=nil{t.Fatal(e)}
 release,e:=cfg.BeginSharedFrontWriter();if e!=nil{t.Fatal(e)}
 defer release()
 digest,e:=cfg.WithSnapshotDigest();if e!=nil{t.Fatal(e)}
 check:=func(want []byte){t.Helper();got,e:=os.ReadFile(path);if e!=nil||!bytes.Equal(got,want){t.Fatal("unexpected active file",e)}}
 // Validation failure cannot replace the old route or expose diagnostics.
 if e=os.WriteFile(validator,[]byte("#!/bin/sh\necho 'fixture-private-token' >&2\nexit 1\n"),0755);e!=nil{t.Fatal(e)}
 if e=publishManagedNaive(cfg,digest,validator,path,old,true,next);e==nil||strings.Contains(e.Error(),"fixture-private-token"){t.Fatal("invalid validator outcome",e)}
 check(old)
 if e=os.WriteFile(validator,[]byte("#!/bin/sh\nexit 0\n"),0755);e!=nil{t.Fatal(e)}
 foreign:=[]byte("different installed bytes")
 if e=os.WriteFile(path,foreign,0600);e!=nil{t.Fatal(e)}
 if e=publishManagedNaive(cfg,digest,validator,path,old,true,next);!errors.Is(e,config.ErrConcurrentChange){t.Fatal("foreign Caddyfile overwritten",e)}
 check(foreign)
 if e=os.WriteFile(path,old,0600);e!=nil{t.Fatal(e)}
 // A newer persisted config after rendering invalidates the plan even
 // when the Caddyfile still matches the old snapshot.
 fresh,e:=config.LoadFrom(cfg.Path());if e!=nil{t.Fatal(e)}
 fresh.PublicAddress="192.0.2.1";if e=fresh.Save();e!=nil{t.Fatal(e)}
 if e=publishManagedNaive(cfg,digest,validator,path,old,true,next);!errors.Is(e,config.ErrConcurrentChange){t.Fatal("stale renderer accepted",e)}
 check(old)
 // The same in-memory object can be refreshed while a candidate validates.
 // The captured render digest, not only its latest snapshot, must match.
 if e=cfg.RefreshIfChanged();e!=nil{t.Fatal(e)}
 if e=publishManagedNaive(cfg,digest,validator,path,old,true,next);!errors.Is(e,config.ErrConcurrentChange){t.Fatal("old render digest accepted",e)}
 check(old)
 freshDigest,e:=fresh.WithSnapshotDigest();if e!=nil{t.Fatal(e)}
 if e=publishManagedNaive(fresh,freshDigest,validator,path,old,true,next);e!=nil{t.Fatal(e)}
 check(next)
 if e=os.Remove(path);e!=nil{t.Fatal(e)}
 if e=publishManagedNaive(fresh,freshDigest,validator,path,nil,false,next);e!=nil{t.Fatal(e)}
 check(next)
 if e=os.Remove(path);e!=nil{t.Fatal(e)}
 target:=filepath.Join(dir,"foreign")
 if e=os.WriteFile(target,foreign,0600);e!=nil{t.Fatal(e)}
 if e=os.Symlink(target,path);e!=nil{t.Fatal(e)}
 if e=publishManagedNaive(fresh,freshDigest,validator,path,nil,false,next);e==nil{t.Fatal("symlink accepted")}
 got,e:=os.ReadFile(target);if e!=nil||!bytes.Equal(got,foreign){t.Fatal("symlink target changed")}
 entries,e:=os.ReadDir(dir);if e!=nil{t.Fatal(e)}
 for _,entry:=range entries{if strings.HasPrefix(entry.Name(),".Caddyfile-validate-"){t.Fatal("private candidate left behind")}}
}
