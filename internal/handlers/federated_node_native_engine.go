package handlers

import (
 "context"
 "encoding/json"
 "errors"
 "path/filepath"

 "github.com/msVPNco/rovunet-panel/internal/binary"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/quota"
)

// This step installs only the pinned external engine after the exact
// dedicated config and sealed empty strict pool have been confirmed.
// Service activation and public TLS acceptance are separate gates.
func PrepareNativeFederationEngine(ctx context.Context)error{
 dir:=config.DefaultConfigDir
 if e:=nativeSafeLineage(dir);e!=nil{return e}
 raw,e:=nativePrivateFile(filepath.Join(dir,nativeConfigReceiptFile),4096);if e!=nil{return e}
 var receipt nativeConfigReceipt
 if json.Unmarshal(raw,&receipt)!=nil||receipt.Version!=1{return errors.New("dedicated configuration receipt unavailable")}
 if e=VerifyNativeFederationConfig(ctx,receipt.Input.Domain,receipt.Input.IP,receipt.Input.Email);e!=nil{return e}
 cfg,e:=config.Load();if e!=nil{return e}
 native:=cfg.GetTunnel("vless")
 b:=config.CanonicalFederationPool(cfg.Path(),cfg.ServerID)
 if cfg.ServerID!=receipt.Server||native==nil||native.VLESS==nil||native.VLESS.FederationPool==nil||*native.VLESS.FederationPool!=b||len(cfg.Users)!=0||len(cfg.Archived)!=0{
  return errors.New("dedicated empty strict native pool binding required before engine installation")
 }
 store,e:=quota.Open(ctx,b.Directory,cfg.ServerID,b.Store);if e!=nil{return e}
 if e=store.Close();e!=nil{return e}
 return binary.EnsureDedicatedNaiveRuntime(cfg.ServerID)
}
