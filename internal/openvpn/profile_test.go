package openvpn

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestClientProfileContainsOnlyClientCredential(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := NewAuthority(now.Add(-time.Hour), 5*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ca.IssueClient("account-42", now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.IssueServer("vpn.example.test", now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("# fixture only\n-----BEGIN OpenVPN Static key V1-----\n" +
		strings.Repeat("1234567890abcdef1234567890abcdef\n", 16) +
		"-----END OpenVPN Static key V1-----\n")
	profile, err := ClientProfile("vpn.example.test", 1194, "vpn.example.test", ca.CertificatePEM(), key, client)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range [][]byte{client.KeyPEM, client.CertPEM, ca.CertificatePEM(),
		[]byte("verify-x509-name vpn.example.test name\n"), []byte("<tls-crypt>\n")} {
		if !bytes.Contains(profile, required) {
			t.Fatal("profile is missing expected client material")
		}
	}
	if bytes.Contains(profile, server.KeyPEM) || bytes.Contains(profile, server.CertPEM) {
		t.Fatal("profile contains server material")
	}
	for _, host := range []string{"127.0.0.1\nscript-security 2", "vpn.example/-x", "::", "ff01::1"} {
		if _, err := ClientProfile(host, 1194, "vpn.example.test", ca.CertificatePEM(), key, client); err == nil {
			t.Fatal("unsafe endpoint accepted")
		}
	}
	if _, err := ClientProfile("vpn.example.test", 1194, "vpn.example.test", ca.CertificatePEM(), key, server); err == nil {
		t.Fatal("issued a client profile for a server certificate")
	}
}
