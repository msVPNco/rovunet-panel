package openvpn

import (
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestIdentitySeparatesClientAndServerAndBoundsValidity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := NewAuthority(now.Add(-time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.IssueServer("vpn.example.test", now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	client, err := ca.IssueClient("account-42", now.Add(-time.Minute), now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if server.Certificate.SerialNumber.Cmp(client.Certificate.SerialNumber) == 0 {
		t.Fatal("duplicate serial")
	}
	if _, err := ca.IssueClient("account\nscript-security 2", now, now.Add(time.Hour)); err == nil {
		t.Fatal("accepted a configuration directive as an identity")
	}
	if _, err := ca.IssueClient("account-42", now, now.Add(48*time.Hour)); err == nil {
		t.Fatal("issued a client beyond CA validity")
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.CertificatePEM())
	for _, tc := range []struct {
		cert *x509.Certificate
		role x509.ExtKeyUsage
		at   time.Time
		want bool
	}{
		{server.Certificate, x509.ExtKeyUsageServerAuth, now, true},
		{server.Certificate, x509.ExtKeyUsageClientAuth, now, false},
		{client.Certificate, x509.ExtKeyUsageClientAuth, now, true},
		{client.Certificate, x509.ExtKeyUsageServerAuth, now, false},
		{client.Certificate, x509.ExtKeyUsageClientAuth, now.Add(6 * time.Minute), false},
	} {
		_, err := tc.cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: tc.at, KeyUsages: []x509.ExtKeyUsage{tc.role}})
		if (err == nil) != tc.want {
			t.Fatalf("unexpected verification for %s at %s: %v", tc.cert.Subject.CommonName, tc.at, err)
		}
	}
	modified := *client.Certificate
	modified.SerialNumber = big.NewInt(2)
	raw, err := ca.RevocationList(2, now, now.Add(time.Hour), []*x509.Certificate{&modified})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	list, err := x509.ParseRevocationList(block.Bytes)
	if err != nil || list.CheckSignatureFrom(ca.cert) != nil ||
		len(list.RevokedCertificateEntries) != 1 ||
		list.RevokedCertificateEntries[0].SerialNumber.Cmp(client.Certificate.SerialNumber) != 0 {
		t.Fatal("invalid CRL signature or serial")
	}
	if _, err := ca.RevocationList(3, now, now.Add(time.Hour), []*x509.Certificate{client.Certificate, client.Certificate}); err == nil {
		t.Fatal("duplicate revoked certificate accepted")
	}
}
