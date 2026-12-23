package handlers

import (
 "context"
 "errors"
 "testing"
 "time"
)
func TestSharedQuotaNativeActivationBound(t *testing.T){
 checks:=0
 e:=waitNativeActivation(context.Background(),time.Second,time.Millisecond,func(context.Context)error{checks++;if checks<3{return errors.New("listener pending")};return nil})
 if e!=nil||checks!=3{t.Fatal("activation retry failed",checks,e)}
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 if e=waitNativeActivation(ctx,time.Second,time.Millisecond,func(c context.Context)error{return c.Err()});e==nil{t.Fatal("cancelled activation accepted")}
}
