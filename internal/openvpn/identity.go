// Package openvpn provides certificate material for an isolated OpenVPN trial.
// Server processes receive leaf keys, never the issuing CA's private key.
package openvpn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"regexp"
	"time"
)

var commonName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

type Authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

type Identity struct {
	Certificate *x509.Certificate
	CertPEM     []byte
	KeyPEM      []byte
}

func NewAuthority(now time.Time, lifetime time.Duration) (*Authority, error) {
	starts, expires := now.UTC().Truncate(time.Second), now.Add(lifetime).UTC().Truncate(time.Second)
	if !expires.After(starts) {
		return nil, errors.New("invalid CA lifetime")
	}
	cert := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "Rovunet OpenVPN CA"},
		NotBefore:             starts,
		NotAfter:              expires,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	parsed, key, err := generateCertificate(cert, nil)
	if err != nil {
		return nil, err
	}
	return &Authority{cert: parsed, key: key}, nil
}

func (a *Authority) CertificatePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})
}

func (a *Authority) IssueServer(name string, starts, expires time.Time) (Identity, error) {
	return a.issue(name, starts, expires, x509.ExtKeyUsageServerAuth)
}

func (a *Authority) IssueClient(accountID string, starts, expires time.Time) (Identity, error) {
	return a.issue(accountID, starts, expires, x509.ExtKeyUsageClientAuth)
}

func (a *Authority) issue(name string, starts, expires time.Time, usage x509.ExtKeyUsage) (Identity, error) {
	starts, expires = starts.UTC().Truncate(time.Second), expires.UTC().Truncate(time.Second)
	if !commonName.MatchString(name) || !expires.After(starts) ||
		starts.Before(a.cert.NotBefore) || expires.After(a.cert.NotAfter) {
		return Identity{}, errors.New("invalid OpenVPN leaf identity or validity")
	}
	cert := &x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		NotBefore:   starts,
		NotAfter:    expires,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	parsed, key, err := generateCertificate(cert, a)
	if err != nil {
		return Identity{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		Certificate: parsed,
		CertPEM:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: parsed.Raw}),
		KeyPEM:      pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
	}, nil
}

// RevocationList issues a complete snapshot. The caller owns durable serial
// history and strictly increasing CRL numbers across restarts.
func (a *Authority) RevocationList(number int64, issued, expires time.Time, revoked []*x509.Certificate) ([]byte, error) {
	issued, expires = issued.UTC().Truncate(time.Second), expires.UTC().Truncate(time.Second)
	if number <= 0 || !expires.After(issued) || issued.Before(a.cert.NotBefore) || expires.After(a.cert.NotAfter) {
		return nil, errors.New("invalid OpenVPN CRL identity or validity")
	}
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	seen := make(map[string]bool, len(revoked))
	for _, cert := range revoked {
		if cert == nil {
			return nil, errors.New("missing OpenVPN certificate in CRL")
		}
		// Read the serial from the signed DER, rather than mutable fields
		// of the caller's parsed certificate.
		leaf, err := x509.ParseCertificate(cert.Raw)
		if err != nil || leaf.SerialNumber.Sign() <= 0 ||
			!bytes.Equal(leaf.RawIssuer, a.cert.RawSubject) || leaf.CheckSignatureFrom(a.cert) != nil || leaf.IsCA {
			return nil, errors.New("CRL entry is not a leaf of this OpenVPN CA")
		}
		serial := leaf.SerialNumber.String()
		if seen[serial] {
			return nil, errors.New("duplicate serial in OpenVPN CRL")
		}
		seen[serial] = true
		entries = append(entries, x509.RevocationListEntry{SerialNumber: leaf.SerialNumber, RevocationTime: issued})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: issued, NextUpdate: expires,
		RevokedCertificateEntries: entries,
	}, a.cert, a.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), nil
}

func generateCertificate(template *x509.Certificate, issuer *Authority) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 159), big.NewInt(1)))
	if err != nil {
		return nil, nil, err
	}
	template.SerialNumber = serial.Add(serial, big.NewInt(1))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	parent, signer := template, key
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}
