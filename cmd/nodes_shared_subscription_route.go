package cmd

import (
 "crypto/subtle"
 "os"
 "path/filepath"
 "strings"

 "github.com/msVPNco/rovunet-panel/internal/config"
)
func legacyOwnsSubscriptionToken(path,token string)(bool,error){
 cfg,e:=config.LoadFrom(path)
 if os.IsNotExist(e){if _,parentErr:=os.Lstat(filepath.Dir(path));os.IsNotExist(parentErr){return false,nil};return false,e}
 if e!=nil{return false,e}
 if e=cfg.ValidateSubscriptionTokens();e!=nil{return false,e}
 owned:=0
 for _,u:=range cfg.Users{owned|=subtle.ConstantTimeCompare([]byte(strings.ToLower(u.SubToken)),[]byte(token))}
 for _,u:=range cfg.Archived{owned|=subtle.ConstantTimeCompare([]byte(strings.ToLower(u.SubToken)),[]byte(token))}
 return owned!=0,nil
}
