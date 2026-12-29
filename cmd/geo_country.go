package cmd

import (
 "context"
 "fmt"
 "net"
 "os"
 "strings"
 "syscall"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/actions"
 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/geocountry"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/spf13/cobra"
)

func geoCountryCommand() *cobra.Command {
 var refresh,reset bool
 var manual string
 command:=&cobra.Command{Use:"geo-country",Short:"Show, detect or override the server country (presentation only)",Args:cobra.NoArgs,PersistentPreRunE:func(*cobra.Command,[]string)error{return nil},RunE:func(cmd *cobra.Command,args []string)error{
  modes:=0;for _,v:=range []bool{refresh,reset,manual!=""}{if v{modes++}};if modes>1{return fmt.Errorf("choose only one of --refresh, --auto, --set")}
  cfg,err:=config.Load();if err!=nil{return err};now:=time.Now().UTC()
  fmt.Fprintln(cmd.OutOrStdout(),geocountry.Attribution)
  if modes==0 {code:=geocountry.Current(cfg.Path(),cfg.ServerID,now);if code==""{code="unknown"};fmt.Fprintln(cmd.OutOrStdout(),"Server country:",code);return nil}
  if os.Geteuid()!=0{return fmt.Errorf("run country configuration as root")}
  lock,err:=os.OpenFile(cfg.Path()+".geo.lock",os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW,0600);if err!=nil{return err};defer lock.Close()
  if err=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX);err!=nil{return err};defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
  if err=cfg.RefreshIfChanged();err!=nil{return err}
  prior,_:=geocountry.Read(cfg.Path(),cfg.ServerID)
  if refresh&&prior.Source=="manual" {fmt.Fprintln(cmd.OutOrStdout(),"Manual server country:",prior.Country);return handlers.WriteSubscriptions(cfg,&actions.StdOutput{})}
  next:=geocountry.State{Version:1,ServerID:cfg.ServerID,Checked:now}
  if manual!="" {
   next.Country=strings.ToUpper(strings.TrimSpace(manual));next.Source="manual";if !geocountry.Valid(next.Country){return fmt.Errorf("invalid ISO 3166-1 alpha-2 country code")}
  }else{
   ctx,cancel:=context.WithTimeout(cmd.Context(),110*time.Second);defer cancel()
   var direct string
   if c,e:=net.Dial("udp","8.8.8.8:80");e==nil{direct=c.LocalAddr().(*net.UDPAddr).IP.String();c.Close()}
   ip,e:=geocountry.Address(ctx,cfg.PublicAddress,direct);if e!=nil{return e}
   country,month,e:=geocountry.Detect(ctx,cfg.Path(),ip,now);if e!=nil{return e}
   next.Country=country;next.Month=month;next.IP=ip.String();next.Source="db-ip"
  }
  if err=geocountry.Save(cfg.Path(),next);err!=nil{return err}
  fmt.Fprintln(cmd.OutOrStdout(),"Server country:",next.Country,"("+next.Source+")")
  // Re-publish through the existing guarded writer, including v2 account status.
  return handlers.WriteSubscriptions(cfg,&actions.StdOutput{})
 }}
 command.Flags().BoolVar(&refresh,"refresh",false,"Detect automatically; respect a manual country")
 command.Flags().BoolVar(&reset,"auto",false,"Resume detection; replace a manual country only after successful detection")
 command.Flags().StringVar(&manual,"set","","Explicit ISO country, e.g. DE, for a datacenter or routed server")
 return command
}
func init(){rootCmd.AddCommand(geoCountryCommand())}
