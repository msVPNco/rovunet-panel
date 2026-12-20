// Package geocountry manages presentation-only location data. It never uses
// the subscriber's IP or resolves CDN/SNI domains to guess a server country.
package geocountry

import (
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "time"

 "github.com/msVPNco/rovunet-panel/internal/safefile"
)

const Attribution = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
const codes = " AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW "

func Valid(code string) bool { return len(code)==2 && strings.Contains(codes," "+code+" ") }

// Label deliberately starts with both a flag and ISO code; legacy Android and
// Windows country parsers already recognize either. Do not touch profile IDs.
func Label(code, label string) string {
 if !Valid(code) || label=="" { return label }
 flag := string([]rune{0x1f1e6+rune(code[0]-'A'),0x1f1e6+rune(code[1]-'A')})
 prefix := flag+" ["+code+"] "
 if strings.HasPrefix(label,prefix) { return label }
 return prefix+label
}

type State struct {
 Version int `json:"version"`
 ServerID string `json:"server_id,omitempty"`
 Country string `json:"country"`
 Source string `json:"source"` // manual or db-ip
 IP string `json:"ip,omitempty"`
 Month string `json:"database_month,omitempty"`
 Checked time.Time `json:"checked"`
}

func statePath(configPath string) string { return filepath.Join(filepath.Dir(configPath),"geo-country.json") }

func Read(configPath, serverID string) (State,error) {
 var state State
 if configPath=="" { return state,fmt.Errorf("config path is not set") }
 path:=statePath(configPath)
 info,err:=os.Lstat(path)
 if err!=nil { return state,err }
 if !info.Mode().IsRegular()||info.Size()>4096 { return state,fmt.Errorf("invalid geographic state file") }
 b,err:=os.ReadFile(path); if err!=nil{return state,err}
 if err=json.Unmarshal(b,&state);err!=nil{return State{},err}
 if state.Version!=1||state.ServerID!=serverID||!Valid(state.Country)||(state.Source!="manual"&&state.Source!="db-ip") { return State{},fmt.Errorf("invalid or unrelated geographic state") }
 return state,nil
}

func Current(configPath, serverID string, now time.Time) string {
 s,err:=Read(configPath,serverID);if err!=nil{return ""}
 if s.Source=="manual" {return s.Country}
 if s.Checked.IsZero()||s.Checked.After(now.Add(time.Minute))||now.Sub(s.Checked)>7*24*time.Hour {return ""}
 return s.Country
}

func Save(configPath string, s State) error {
 if configPath==""||s.Version!=1||!Valid(s.Country)||(s.Source!="manual"&&s.Source!="db-ip") {return fmt.Errorf("invalid geographic state")}
 b,err:=json.MarshalIndent(s,"","  ");if err!=nil{return err}
 return safefile.Write(statePath(configPath),append(b,'\n'),0600)
}
