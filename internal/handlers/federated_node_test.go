package handlers

import (
 "errors"
 "testing"
 "github.com/msVPNco/rovunet-panel/internal/sharedquota"
)

func TestSharedQuotaNativeReadiness(t *testing.T){
 cfg,_:=finiteFixture25(t)
 n:=FederatedNode{Cfg:cfg}
 active:=func(string)error{return nil}
 if e:=n.checkReadiness(cfg.ServerID,active);e==nil{t.Fatal("unmigrated pool accepted")}
 if e:=BindFiniteAccounting(cfg);e!=nil{t.Fatal(e)}
 var seen []string
 if e:=n.checkReadiness(cfg.ServerID,func(tag string)error{seen=append(seen,tag);return nil});e!=nil{t.Fatal(e)}
 if len(seen)!=2||seen[0]!="vless"||seen[1]!="naive"{t.Fatal("both service checks required",seen)}
 if e:=n.checkReadiness(cfg.ServerID,func(tag string)error{if tag=="naive"{return errors.New("service down")};return nil});e==nil{t.Fatal("inactive front accepted")}
 if e:=n.checkReadiness(sharedquota.ID(),active);e==nil{t.Fatal("wrong identity accepted")}
}
