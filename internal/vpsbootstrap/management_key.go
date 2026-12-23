package vpsbootstrap

import (
 "encoding/base64"
 _ "embed"
 "errors"
 "net"
 "strings"
 "time"

 "golang.org/x/crypto/ssh"
)

//go:embed management-key.sh
var managementScript string

func managementPayload(key ssh.PublicKey)(string,error){
 if key==nil||key.Type()!=ssh.KeyAlgoED25519{return "",errors.New("dedicated Ed25519 SSH public key required")}
 raw:=key.Marshal()
 parsed,e:=ssh.ParsePublicKey(raw)
 if e!=nil||parsed.Type()!=ssh.KeyAlgoED25519||len(raw)!=51{return "",errors.New("invalid management public key")}
 // No operator text is interpolated: only canonical base64 characters.
 return "RV_KEY='"+base64.StdEncoding.EncodeToString(raw)+"'\n"+managementScript,nil
}

// Internal building block for onboarding, not a standalone root-key installer.
// The caller must first verify the host and prove the candidate node's
// identity/readiness within the verified connection. Key-only reconnect and
// a signed agent challenge must still succeed before ledger enrollment.
func installManagementKey(client *ssh.Client,raw net.Conn,key ssh.PublicKey)(bool,error){
 payload,e:=managementPayload(key);if e!=nil{return false,e}
 _=raw.SetDeadline(time.Now().Add(20*time.Second))
 session,e:=client.NewSession();if e!=nil{return false,errors.New("cannot open management key session")}
 defer session.Close()
 session.Stdin=strings.NewReader(payload)
 var out limitedBuffer
 session.Stdout=&out
 if e=session.Run(prepareCommand);e!=nil{return false,errors.New("restricted management key operation refused or failed")}
 switch out.String(){
 case "installed\n":return false,nil
 case "already-installed\n":return true,nil
 default:return false,errors.New("invalid management key response")
 }
}
