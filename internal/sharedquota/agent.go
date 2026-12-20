package sharedquota

import ("errors";"time";"github.com/msVPNco/rovunet-panel/internal/federation")

// NodeRecord is persisted before side effects. A closing tombstone is
// irreversible, including when a close arrives before a delayed open.
type NodeRecord struct {
 Grant Grant `json:"grant"`
 Phase string `json:"phase"`
 Password string `json:"password"`
 Token string `json:"token"`
 Final *Report `json:"final,omitempty"`
}
func (r NodeRecord) Username()string{return "rvf-"+r.Grant.ID[:24]}
func (r NodeRecord) LocalAccount()string{return Derived(r.Grant.ID+"/account")}
func (r NodeRecord) LocalPeriod()string{return Derived(r.Grant.ID+"/period")}
type Adapter interface{
 Provision(NodeRecord)error
 Inspect(NodeRecord)(Report,error)
 Close(NodeRecord)(Report,error)
}
type Journal interface{
 Load(id string)(*NodeRecord,error)
 Save(NodeRecord)error
}
func Execute(j Journal,a Adapter,q Request,now time.Time)(Report,error){
 if q.Grant.Validate()!=nil||!federation.ID(q.Nonce){return Report{},errors.New("invalid request")}
 r,e:=j.Load(q.Grant.ID);if e!=nil{return Report{},e}
 if r!=nil&&r.Grant!=q.Grant{return Report{},errors.New("grant ID reused with different scope")}
 if r!=nil&&r.Phase=="closed"{
  if r.Final==nil{return Report{},errors.New("missing closed receipt")}
  v:=*r.Final;v.Nonce=q.Nonce;return v,ValidateReport(v,q)
 }
 if r==nil{
  if q.Action=="inspect"{return Report{},errors.New("unknown grant")}
  r=&NodeRecord{Grant:q.Grant,Phase:"pending",Password:ID()+ID(),Token:ID()}
  if q.Action=="close"{
   v:=Report{Version:1,Nonce:q.Nonce,Grant:q.Grant,Phase:"closed"}
   r.Phase="closed";r.Final=&v
   if e=j.Save(*r);e!=nil{return Report{},e};return v,nil
  }
  if e=j.Save(*r);e!=nil{return Report{},e}
 }
 if q.Action=="close"||r.Phase=="closing"{
  r.Phase="closing";if e=j.Save(*r);e!=nil{return Report{},e}
  v,e:=a.Close(*r);if e!=nil{return Report{},e}
  v.Version=1;v.Nonce=q.Nonce;v.Grant=q.Grant;v.Phase="closed";v.Android=nil;v.Windows=nil
  if e=ValidateReport(v,Request{Nonce:q.Nonce,Grant:q.Grant,Action:"close"});e!=nil{return Report{},e}
  r.Phase="closed";r.Final=&v;if e=j.Save(*r);e!=nil{return Report{},e};return v,nil
 }
 if q.Action=="open"{
  if q.Grant.Expires<=now.Unix(){return Report{},errors.New("grant expired")}
  if e=a.Provision(*r);e!=nil{return Report{},e}
  r.Phase="active";if e=j.Save(*r);e!=nil{return Report{},e}
 }else if r.Phase!="active"{return Report{},errors.New("grant provisioning incomplete")}
 v,e:=a.Inspect(*r);if e!=nil{return Report{},e}
 v.Version=1;v.Nonce=q.Nonce;v.Grant=q.Grant;v.Phase="active"
 return v,ValidateReport(v,q)
}
