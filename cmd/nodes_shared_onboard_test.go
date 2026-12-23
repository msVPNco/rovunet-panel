package cmd

import(
 "testing"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)
func TestSharedQuotaDedicatedCandidate(t *testing.T){
 cfg:=&config.Config{ServerID:sharedquota.ID()}
 if !dedicatedNode(cfg){t.Fatal("empty candidate refused")}
 cfg.Users=[]config.UserConfig{{Username:"legacy"}}
 if dedicatedNode(cfg){t.Fatal("legacy user accepted")}
 cfg.Users[0].FederationGrant=sharedquota.ID()
 if !dedicatedNode(cfg){t.Fatal("federation retry refused")}
 cfg.Archived=[]config.ArchivedUser{{UserConfig:config.UserConfig{Username:"previous"}}}
 if dedicatedNode(cfg){t.Fatal("legacy archived account accepted")}
 cfg.Archived[0].FederationGrant=sharedquota.ID()
 if !dedicatedNode(cfg){t.Fatal("federation archive refused")}
 cfg.RecoverySealed=true
 if dedicatedNode(cfg){t.Fatal("sealed node accepted")}
}
