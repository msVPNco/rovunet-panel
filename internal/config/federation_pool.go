package config

import (
 "crypto/sha256"
 "encoding/hex"
 "path/filepath"
)

// CanonicalFederationPool is the same local authority used by finite
// accounting migration for an unbound server. It is not a new account,
// a replacement store, or a reference to a coordinator's database.
func CanonicalFederationPool(path,server string) SQLiteBinding{
 digest:=func(s string)string{b:=sha256.Sum256([]byte(s));return hex.EncodeToString(b[:])[:32]}
 dir:=filepath.Join(path+".finite-accounting","db")
 if path==DefaultConfigFile{dir=filepath.Join("/var/lib/rovunet-quota","finite-"+digest(server),"db")}
 return SQLiteBinding{Directory:dir,Store:digest(server+"/finite-pool-v1")}
}
