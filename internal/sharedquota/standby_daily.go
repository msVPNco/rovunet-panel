//go:build linux

package sharedquota

import (
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "time"

 "golang.org/x/sys/unix"
)

// Seven bounded UTC-day slots, independent of the authoritative highwater.
// Each slot holds the first acknowledged full encrypted checkpoint of its day.
// It is a recovery artifact only, never input to AcceptStandbyCheckpoint.
const standbyDailyPurpose = "rovunet/standby-daily-archive/v1"
const standbyDailySlots int64 = 7

type standbyDailyBody struct {
 Version int `json:"version"`
 Purpose string `json:"purpose"`
 Day int64 `json:"utc_day"`
 Record json.RawMessage `json:"record"`
}
type standbyDailyArchive struct {
 Body json.RawMessage `json:"body"`
 Signature []byte `json:"signature"`
}

func standbyDailyName(day int64)string{return fmt.Sprintf("daily-%d.json",day%standbyDailySlots)}

func writeStandbyDaily(dir *os.File,r *standbyRecord,key ed25519.PrivateKey,now time.Time)error{
 day:=now.Unix()/86400
 if day<=0||r==nil||r.Sequence==0||len(key)!=ed25519.PrivateKeySize{return errors.New("invalid daily checkpoint")}
 name:=standbyDailyName(day)
 pub:=key.Public().(ed25519.PublicKey)
 raw,err:=readStandbyFile(dir,name)
 replace:=false
 if err==nil{
  var env standbyDailyArchive
  var b standbyDailyBody
  var old standbyRecord
  if !standbyCanonical(raw,&env)||!ed25519.Verify(pub,env.Body,env.Signature)||!standbyCanonical(env.Body,&b)||
   b.Version!=1||b.Purpose!=standbyDailyPurpose||b.Day<=0||standbyDailyName(b.Day)!=name||
   !standbyCanonical(b.Record,&old)||old.Version!=1||old.Pins!=r.Pins||old.Sequence==0||
   old.Sequence>r.Sequence||(old.Sequence==r.Sequence&&old.Digest!=r.Digest)||b.Day>day{
   return errors.New("daily checkpoint slot invalid or ahead of current state")
  }
  if b.Day==day{return dir.Sync()}
  // Never replace an unverified, newer or foreign file.
  replace=true
 }else if !errors.Is(err,unix.ENOENT){return err}
 record,err:=json.Marshal(r);if err!=nil{return err}
 b,err:=json.Marshal(standbyDailyBody{Version:1,Purpose:standbyDailyPurpose,Day:day,Record:record});if err!=nil{return err}
 archive,err:=json.Marshal(standbyDailyArchive{Body:b,Signature:ed25519.Sign(key,b)});if err!=nil{return err}
 return publishStandbyRaw(dir,name,archive,replace)
}
