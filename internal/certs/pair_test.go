package certs

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSelfSignedIPCertificateHasIPAddressSAN(t *testing.T) {
	d := t.TempDir()
	cert, key := filepath.Join(d, "cert"), filepath.Join(d, "key")
	if e := GenerateSelfSigned(cert, key, "127.0.0.1"); e != nil {
		t.Fatal(e)
	}
	pair, e := tls.LoadX509KeyPair(cert, key)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("IP SAN missing")
	}
}

func TestSelfSignedRetryPreservesIdentityAndNeverTruncatesUnknownKey(t *testing.T) {
	d := t.TempDir()
	cert, key := filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem")
	if e := GenerateSelfSigned(cert, key, "test.example"); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(cert)
	beforeKey, _ := os.ReadFile(key)
	if e := GenerateSelfSigned(cert, key, "test.example"); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(cert)
	afterKey, _ := os.ReadFile(key)
	if !bytes.Equal(before, after) || !bytes.Equal(beforeKey, afterKey) {
		t.Fatal("retry rotated a valid identity")
	}
	d = t.TempDir()
	cert, key = filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem")
	os.WriteFile(key, []byte("unowned key"), 0600)
	if GenerateSelfSigned(cert, key, "test.example") == nil {
		t.Fatal("partial foreign key accepted")
	}
	got, _ := os.ReadFile(key)
	if string(got) != "unowned key" {
		t.Fatal("partial foreign key changed")
	}
	if _, e := os.Stat(cert); !os.IsNotExist(e) {
		t.Fatal("published incomplete certificate")
	}
}

func TestSelfSignedKeySymlinkNeverFollowed(t *testing.T) {
	d := t.TempDir()
	outside := filepath.Join(t.TempDir(), "foreign")
	os.WriteFile(outside, []byte("keep"), 0600)
	cert, key := filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem")
	os.Symlink(outside, key)
	if GenerateSelfSigned(cert, key, "test.example") == nil {
		t.Fatal("symlink accepted")
	}
	data, _ := os.ReadFile(outside)
	if string(data) != "keep" {
		t.Fatal("foreign object changed")
	}
}

func TestSelfSignedCreationResumesExactPairAfterKeyPublishCrash(t *testing.T) {
	seed := t.TempDir()
	seedCert, seedKey := filepath.Join(seed, "cert"), filepath.Join(seed, "key")
	if e := GenerateSelfSigned(seedCert, seedKey, "test.example"); e != nil {
		t.Fatal(e)
	}
	certData, _ := os.ReadFile(seedCert)
	keyData, _ := os.ReadFile(seedKey)
	d := t.TempDir()
	cert, key := filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem")
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(cert+"\x00"+key)))[:16]
	prefix := ".rovunet-certpair-" + id
	stage, e := os.MkdirTemp(d, prefix+"-")
	if e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(stage, "cert.pem"), certData, 0600)
	os.WriteFile(filepath.Join(stage, "key.pem"), keyData, 0600)
	tx := pendingPair{Schema: 1, Cert: cert, Key: key, Domain: "test.example", Stage: filepath.Base(stage)}
	data, _ := json.Marshal(tx)
	os.WriteFile(filepath.Join(d, prefix+".json"), data, 0600)
	if e = os.Link(filepath.Join(stage, "key.pem"), key); e != nil {
		t.Fatal(e)
	}
	if e = GenerateSelfSigned(cert, key, "test.example"); e != nil {
		t.Fatal(e)
	}
	got, _ := os.ReadFile(cert)
	if !bytes.Equal(got, certData) {
		t.Fatal("recovery created a second certificate")
	}
	got, _ = os.ReadFile(key)
	if !bytes.Equal(got, keyData) {
		t.Fatal("recovery created a second key")
	}
}
