package config

import (
 "encoding/json"
 "errors"
)

var ErrSharedLegacyAuthority = errors.New("shared legacy account is managed by coordinator; independent authority changes are blocked")

// LegacyAuthorityDigest pins the protected account and server/front/routes,
// NOT unrelated users. Only an unambiguous active account and its exact
// partition marker supply this private authority digest.
func LegacyAuthorityDigest(c *Config,account,operation string)(string,error){
 if c==nil||!legacyHex(account,16)||!legacyHex(operation,16){return "",ErrSharedLegacyAuthority}
 var selected *UserConfig
 for i:=range c.Users{
  u:=&c.Users[i]
  if u.AccountID!=account&&u.SharedLegacyOperation!=operation{continue}
  if selected!=nil||u.AccountID!=account||u.SharedLegacyOperation!=operation{return "",ErrSharedLegacyAuthority}
  selected=u
 }
 if selected==nil||!legacyHex(selected.PeriodID,16)||!legacyHex(selected.SubToken,16)||selected.Password==""||selected.SQLiteMeter==nil||selected.QuotaGB<=0||selected.FederationGrant!=""{return "",ErrSharedLegacyAuthority}
 overlaps:=func(u UserConfig)bool{return u.AccountID==selected.AccountID||u.PeriodID==selected.PeriodID||u.SubToken==selected.SubToken||u.Username==selected.Username||u.SharedLegacyOperation==operation}
 for i:=range c.Users{if &c.Users[i]!=selected&&overlaps(c.Users[i]){return "",ErrSharedLegacyAuthority}}
 for _,u:=range c.Archived{if overlaps(u.UserConfig){return "",ErrSharedLegacyAuthority}}
 raw,e:=json.Marshal(c);if e!=nil{return "",e}
 fields,e:=legacyObject(raw);if e!=nil{return "",e}
 delete(fields,"users");delete(fields,"archived")
 fields["users"],e=json.Marshal([]UserConfig{*selected});if e!=nil{return "",e}
 raw,e=json.Marshal(fields);if e!=nil{return "",e}
 return legacyDigest(raw),nil
}

// Ordinary persistence may neither create a new marker nor drop/change an
// existing one. Unrelated accounts may change without invalidating the pin.
func checkLegacyAuthorityChange(old []byte,next *Config)error{
 var before Config
 if len(old)>0{if e:=json.Unmarshal(old,&before);e!=nil{return e}}
 seen:=map[string]bool{}
 for _,a:=range before.Users{
  if a.SharedLegacyOperation==""{continue}
  d,e:=LegacyAuthorityDigest(&before,a.AccountID,a.SharedLegacyOperation);if e!=nil{return e}
  n,e:=LegacyAuthorityDigest(next,a.AccountID,a.SharedLegacyOperation);if e!=nil||n!=d{return ErrSharedLegacyAuthority}
  seen[a.SharedLegacyOperation]=true
 }
 for _,a:=range next.Users{if a.SharedLegacyOperation!=""&&!seen[a.SharedLegacyOperation]{return ErrSharedLegacyAuthority}}
 for _,a:=range next.Archived{if a.SharedLegacyOperation!=""{return ErrSharedLegacyAuthority}}
 return nil
}

// Existing destructive operations are not yet coordinated with remote
// escrow. Reject before they touch services, keys, or state on disk.
func (c *Config) HasSharedLegacyAuthority()bool{
 for _,u:=range c.Users{if u.SharedLegacyOperation!=""{return true}}
 for _,u:=range c.Archived{if u.SharedLegacyOperation!=""{return true}}
 return false
}
