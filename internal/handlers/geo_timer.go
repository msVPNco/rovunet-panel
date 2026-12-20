package handlers

import (
 "fmt"
 "os/exec"
 "path/filepath"
 "strings"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/safefile"
)

const geoService = `[Unit]
Description=Refresh Rovunet server country from DB-IP Lite
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=%s geo-country --refresh
TimeoutStartSec=180
`
const geoTimer = `[Unit]
Description=Refresh estimated server country daily

[Timer]
OnActiveSec=2min
OnCalendar=daily
RandomizedDelaySec=15s
Persistent=true

[Install]
WantedBy=timers.target
`

// EnsureGeoTimer is a best-effort, independent maintenance task. It does not
// block setup/publication or make geography a connection prerequisite.
func EnsureGeoTimer() error {
 self,e:=config.SelfPath();if e!=nil{return e}
 if strings.ContainsAny(self,"\n\r\"%\\")||strings.ContainsAny(self," \t"){return fmt.Errorf("unsupported panel executable path for geographic timer")}
 for name,body:=range map[string]string{"rovunet-geo-country.service":fmt.Sprintf(geoService,self),"rovunet-geo-country.timer":geoTimer}{
  if e=safefile.Write(filepath.Join("/etc/systemd/system",name),[]byte(body),0644);e!=nil{return e}
 }
 for _,args:=range [][]string{{"daemon-reload"},{"enable","--now","rovunet-geo-country.timer"}}{if _,e=exec.Command("systemctl",args...).CombinedOutput();e!=nil{return fmt.Errorf("could not enable geographic timer: %w",e)}}
 return nil
}
