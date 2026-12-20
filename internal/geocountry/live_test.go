package geocountry

import (
 "context"
 "os"
 "path/filepath"
 "testing"
 "time"
)

// This network test is deliberately not included in the offline, isolated suites.
func TestLiveDBIPCountry(t *testing.T){
 if os.Getenv("ROVUNET_GEO_LIVE")!="1"{t.Skip("live HTTP explicitly opt-in")}
 ctx,cancel:=context.WithTimeout(context.Background(),110*time.Second);defer cancel()
 ip,e:=Address(ctx,"","");if e!=nil{t.Fatal(e)}
 code,month,e:=Detect(ctx,filepath.Join(t.TempDir(),"config.json"),ip,time.Now());if e!=nil{t.Fatal(e)}
 if !Valid(code)||month==""{t.Fatal("invalid live geographical result")}
 t.Logf("Real runner country lookup succeeded (%s, database %s)",code,month)
}
