package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/msVPNco/rovunet-panel/internal/actions"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"os"
	"path/filepath"
 "strings"
)

// Caddy is not running in ExecStartPre, so an online HTTPS probe would
// deadlock boot. Only the config-selected aliases may be exposed at boot.
// The CLI can later resume a not-yet-selected request and do the live probe.
func RecoverBeforeServing(cfg *config.Config) error {
	return withPublicationLock(func() error {
		if e := cfg.RefreshIfChanged(); e != nil {
			return e
		}
		if cfg.Path()!=""&&config.LegacyPartitionPending(cfg.Path()){return config.ErrLegacyPartitionPending}
		if e := resumeCarry(cfg); e != nil {
			return e
		}
		b, e := os.ReadFile(journalPath())
		if os.IsNotExist(e) {
			return writeCurrentSubscriptions(cfg, &actions.StdOutput{})
		}
		if e != nil {
			return e
		}
		var j rotateIntent
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if e = dec.Decode(&j); e != nil || !json.Valid(b) || !validIntent(j) || cfg.ServerID != j.Server {
			return errors.New("unrecognized rotation; refusing to serve")
		}
		u := cfg.GetUser(j.User)
		if u != nil && u.SubToken == j.Old && u.AccountID == j.Account && u.PeriodID == j.Period && rotationEligible(cfg, *u) {
			raw, e := os.ReadFile(cfg.Path())
			if e != nil {
				return e
			}
			if digest(raw) == j.ConfigHash {
				// Rebuild from current authority. Retain the original operation/token
				// and invalidate old staged hashes before dirtying the public generation.
				j.OldHash = ""
				j.BridgeHash = ""
				j.FinalHash = ""
				j.SelectedHash = ""
				if e = saveIntent(j); e != nil {
					return e
				}
				return writeCurrentSubscriptions(cfg, &actions.StdOutput{})
			}
		}
		// After selection, the online probe was already successful. Complete using
		// the recorded hashes; outdated authority instead retires its aliases.
		_, e = resumeRotation(cfg)
		if e != nil && !errors.Is(e, errSuperseded) {
			return e
		}
		return writeCurrentSubscriptions(cfg, &actions.StdOutput{})
	})
}
func validIntent(j rotateIntent) bool {
	return j.Old != j.New && validPublicationID(j.Old, j.New, j.Operation, j.Account, j.Period, j.Server) && filepath.Base(j.Stage) == j.Stage && j.Stage == rotationStage(j) && j.Request == rotationRequest(j.Server, j.User, j.Account, j.Period, j.Operation)
}

// CheckSharedFrontBootReady asks the same identity-minting code used by the
// actual pre-start hook whether this installation can boot without a config
// Save. A pending shared-front journal must fence Save, so require any
// historical identities to have been published before starting a transaction.
// Run while the exclusive maintenance lease is held. Do not recover, mint,
// write, rotate or change anything within this read-only preflight.
func CheckSharedFrontBootReady(cfg *config.Config)error{
 return checkSharedFrontBootReady(cfg,journalPath())
}
func checkSharedFrontBootReady(cfg *config.Config,rotationPath string)error{
 if cfg==nil||cfg.Path()==""{return errors.New("persisted subscription configuration required")}
 if config.LegacyPartitionPending(cfg.Path()){return config.ErrLegacyPartitionPending}
 for _,p:=range []string{cfg.Path()+".carry.pending",rotationPath}{
  if _,e:=os.Lstat(p);!os.IsNotExist(e){return errors.New("subscription carry or rotation pending; complete ordinary maintenance first")}
 }
 if e:=cfg.ValidateSubscriptionTokens();e!=nil{return e}
 if e:=cfg.ValidateAddressIdentities();e!=nil{return e}
 raw,e:=json.Marshal(cfg);if e!=nil{return errors.New("cannot inspect subscription identities")}
 var copy config.Config
 if e=json.Unmarshal(raw,&copy);e!=nil{return errors.New("cannot inspect subscription identities")}
 if mintIDs(&copy){return errors.New("subscription identities need ordinary refresh before activation")}
 for _,u:=range copy.Users{
  if u.SubToken!=strings.ToLower(u.SubToken){return errors.New("noncanonical subscription token; reconcile before activation")}
 }
 for _,u:=range copy.Archived{
  if u.SubToken!=strings.ToLower(u.SubToken){return errors.New("noncanonical archived subscription token; reconcile before activation")}
 }
 return cfg.WithCurrentFile(func()error{return nil})
}
