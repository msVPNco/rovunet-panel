package cmd

import (
 "crypto/ed25519"
 "crypto/rand"
 "encoding/base64"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "syscall"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/config"
 "github.com/msVPNco/rovunet-panel/internal/federation"
 "github.com/msVPNco/rovunet-panel/internal/handlers"
 "github.com/spf13/cobra"
)

func privateRead(path string,limit int)([]byte,error) {
 f,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0);if e!=nil{return nil,fmt.Errorf("cannot open private preview file")};defer f.Close()
 st,e:=f.Stat();if e!=nil{return nil,e}
 owner,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||owner.Uid!=uint32(os.Geteuid())||!st.Mode().IsRegular()||st.Mode().Perm()&0077!=0||st.Size()>int64(limit){return nil,fmt.Errorf("preview input must be a private, owned regular file of bounded size")}
 data,e:=io.ReadAll(io.LimitReader(f,int64(limit)+1));if e!=nil||len(data)>limit{return nil,fmt.Errorf("preview input exceeds limit or cannot be read")};return data,nil
}
func privateCreate(path string,data []byte)error{
 f,e:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW,0600);if e!=nil{return fmt.Errorf("cannot create new private output file")}
 ok:=false;defer func(){f.Close();if !ok{os.Remove(path)}}()
 if n,e:=f.Write(data);e!=nil||n!=len(data){return fmt.Errorf("cannot write preview output")}
 if e=f.Sync();e!=nil{return e};if e=f.Close();e!=nil{return e};ok=true;return nil
}
func previewConfig()(*config.Config,error){
 if os.Geteuid()!=0{return nil,fmt.Errorf("nodes-preview requires root")}
 cfg,e:=config.Load();if e!=nil{return nil,e}
 if e=cfg.RefreshIfChanged();e!=nil{return nil,e}
 if cfg.RecoverySealed||!federation.ID(cfg.ServerID){return nil,fmt.Errorf("panel identity is missing or sealed")}
 return cfg,nil
}
func previewKeyPath(cfg *config.Config)string{return filepath.Join(filepath.Dir(cfg.Path()),"federation-node.key")}

func nodesPreviewCommand()*cobra.Command{
 group:=&cobra.Command{Use:"nodes-preview",Short:"Isolated signed multi-node subscription review (unlimited accounts only)",PersistentPreRunE:func(*cobra.Command,[]string)error{return nil}}
 key:=&cobra.Command{Use:"key",Short:"Create a node key once; print public enrollment information",Args:cobra.NoArgs,RunE:func(c *cobra.Command,args []string)error{
  cfg,e:=previewConfig();if e!=nil{return e}
  pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{return e}
  if e=privateCreate(previewKeyPath(cfg),priv.Seed());e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"node_id:",cfg.ServerID)
  fmt.Fprintln(c.OutOrStdout(),"public_key:",base64.StdEncoding.EncodeToString(pub))
  return nil
 }}
 var account,period,target string
 export:=&cobra.Command{Use:"export",Short:"Export a selected active unlimited account to a private signed snapshot",Args:cobra.NoArgs,RunE:func(c *cobra.Command,args []string)error{
  cfg,e:=previewConfig();if e!=nil{return e}
  seed,e:=privateRead(previewKeyPath(cfg),ed25519.SeedSize);if e!=nil{return e};if len(seed)!=ed25519.SeedSize{return fmt.Errorf("invalid node key")}
  snapshot,e:=handlers.FederationSnapshot(cfg,account,period,time.Now());if e!=nil{return e}
  data,e:=federation.Sign(snapshot,ed25519.NewKeyFromSeed(seed));if e!=nil{return e}
  if e=privateCreate(target,data);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Private snapshot written; node_id:",snapshot.NodeID,"account_id:",snapshot.AccountID,"period_id:",snapshot.PeriodID)
  return nil
 }}
 export.Flags().StringVar(&account,"account-id","","Existing active account ID")
 export.Flags().StringVar(&period,"period-id","","Exact current account period ID")
 export.Flags().StringVar(&target,"out","","New private snapshot file")
 for _,f:=range []string{"account-id","period-id","out"}{_ = export.MarkFlagRequired(f)}

 var roster,out,platform string
 render:=&cobra.Command{Use:"render",Short:"Verify enrolled snapshots and render a private combined feed, without publishing",Args:cobra.NoArgs,RunE:func(c *cobra.Command,args []string)error{
  cfg,e:=previewConfig();if e!=nil{return e}
  data,e:=privateRead(roster,128*1024);if e!=nil{return e}
  m,e:=federation.DecodeManifest(data);if e!=nil{return e}
  local,e:=handlers.FederationLocalFeed(cfg,m.AccountID,m.PeriodID,platform);if e!=nil{return e}
  now:=time.Now();nodes:=make([]federation.Snapshot,0,len(m.Nodes))
  for _,n:=range m.Nodes {
   raw,e:=privateRead(n.SnapshotFile,federation.MaxSnapshot);if e!=nil{return e}
   s,e:=federation.Verify(raw,n,now);if e!=nil{return fmt.Errorf("node %s: %w",n.NodeID,e)}
   nodes=append(nodes,s)
  }
  feed,e:=federation.Combine(local,nodes,platform,cfg.ServerID);if e!=nil{return e}
  if e=privateCreate(out,feed);e!=nil{return e}
  fmt.Fprintln(c.OutOrStdout(),"Private combined feed written; enrolled nodes:",len(nodes))
  return nil
 }}
 render.Flags().StringVar(&roster,"manifest","","Private enrollment manifest")
 render.Flags().StringVar(&out,"out","","New private review feed")
 render.Flags().StringVar(&platform,"platform","windows","windows or android")
 for _,f:=range []string{"manifest","out"}{_ = render.MarkFlagRequired(f)}
 group.AddCommand(key,export,render)
 return group
}
func init(){rootCmd.AddCommand(nodesPreviewCommand())}
