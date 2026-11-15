package certs

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type pendingPair struct {
	Schema                   int `json:"schema"`
	Cert, Key, Domain, Stage string
}

func privatePairFile(path string) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() {
		return nil, errors.New("pair object is not regular")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("pair object has unsafe ownership or write permissions")
	}
	data, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil {
		return nil, e
	}
	if len(data) > 65536 {
		return nil, errors.New("pair object too large")
	}
	return data, nil
}
func validPair(cert, key []byte, domain string) error {
	p, e := tls.X509KeyPair(cert, key)
	if e != nil || len(p.Certificate) == 0 {
		return errors.New("certificate/key pair is invalid")
	}
	leaf, e := x509.ParseCertificate(p.Certificate[0])
	if e != nil {
		return e
	}
	if e = leaf.VerifyHostname(domain); e != nil {
		return e
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("certificate validity requires explicit recovery")
	}
	return nil
}

// Publish only a fresh pair, or finish an exactly bound interrupted creation.
// Existing valid identities are retained; renewal uses an explicit new
// generation/recovery flow. No live key/certificate is truncated or replaced.
func publishSelfSignedPair(certPath, keyPath, domain string, cert, key []byte) error {
	var e error
	certPath, e = filepath.Abs(certPath)
	if e != nil {
		return e
	}
	keyPath, e = filepath.Abs(keyPath)
	if e != nil {
		return e
	}
	dir := filepath.Dir(certPath)
	if certPath == keyPath || dir != filepath.Dir(keyPath) {
		return errors.New("fresh certificate/key must have distinct paths in one directory")
	}
	for p := dir; ; p = filepath.Dir(p) {
		info, e := os.Lstat(p)
		if e != nil || !info.IsDir() {
			return errors.New("certificate parent must be a real directory")
		}
		if p == dir {
			if info.Mode().Perm()&0022 != 0 {
				return errors.New("certificate directory must not be writable by other users")
			}
			if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Geteuid()) {
				return errors.New("certificate directory is not owned by the operator")
			}
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(certPath+"\x00"+keyPath)))[:16]
	prefix := ".rovunet-certpair-" + id
	lock, e := os.OpenFile(filepath.Join(dir, prefix+".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	info, e := lock.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("certificate lock must be a private regular file")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return errors.New("certificate lock has unsafe ownership or links")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		return e
	}
	journal := filepath.Join(dir, prefix+".json")
	pending, e := privatePairFile(journal)
	var tx pendingPair
	if e == nil {
		info, e := os.Lstat(journal)
		if e != nil || info.Mode().Perm()&0077 != 0 {
			return errors.New("pending certificate record must be private")
		}
		if json.Unmarshal(pending, &tx) != nil || tx.Schema != 1 || tx.Cert != certPath || tx.Key != keyPath || tx.Domain != domain || filepath.Base(tx.Stage) != tx.Stage || !strings.HasPrefix(tx.Stage, prefix+"-") {
			return errors.New("invalid pending certificate generation; retained")
		}
		stage := filepath.Join(dir, tx.Stage)
		info, e = os.Lstat(stage)
		if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return errors.New("unsafe pending certificate generation")
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Geteuid()) {
			return errors.New("pending certificate generation has a different owner")
		}
		cert, e = privatePairFile(filepath.Join(stage, "cert.pem"))
		if e != nil {
			return e
		}
		key, e = privatePairFile(filepath.Join(stage, "key.pem"))
		if e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	} else {
		oldCert, ce := privatePairFile(certPath)
		oldKey, ke := privatePairFile(keyPath)
		if ce == nil && ke == nil {
			return validPair(oldCert, oldKey, domain)
		}
		if !os.IsNotExist(ce) || !os.IsNotExist(ke) {
			return errors.New("existing partial or unsafe certificate identity retained; explicit recovery required")
		}
		if e = validPair(cert, key, domain); e != nil {
			return e
		}
		stage, e := os.MkdirTemp(dir, prefix+"-")
		if e != nil {
			return e
		}
		if e = safefile.Write(filepath.Join(stage, "cert.pem"), cert, 0600); e != nil {
			return e
		}
		if e = safefile.Write(filepath.Join(stage, "key.pem"), key, 0600); e != nil {
			return e
		}
		if e = safefile.SyncDir(stage); e != nil {
			return e
		}
		tx = pendingPair{Schema: 1, Cert: certPath, Key: keyPath, Domain: domain, Stage: filepath.Base(stage)}
		data, _ := json.Marshal(tx)
		if e = safefile.Write(journal, data, 0600); e != nil {
			return e
		}
	}
	if e = validPair(cert, key, domain); e != nil {
		return e
	}
	stage := filepath.Join(dir, tx.Stage)
	for _, item := range []struct {
		path, name string
		data       []byte
	}{{keyPath, "key.pem", key}, {certPath, "cert.pem", cert}} {
		old, e := privatePairFile(item.path)
		if e == nil {
			if !bytes.Equal(old, item.data) {
				return errors.New("pending certificate conflicts with existing identity; retained")
			}
		} else if os.IsNotExist(e) {
			if e = os.Link(filepath.Join(stage, item.name), item.path); e != nil {
				return e
			}
		} else {
			return e
		}
		if e = safefile.SyncDir(dir); e != nil {
			return e
		}
	}
	if e = os.Remove(journal); e != nil {
		return e
	}
	if e = safefile.SyncDir(dir); e != nil {
		return e
	}
	// Known private staging files are exact copies of the committed linked pair.
	for _, name := range []string{"cert.pem", "key.pem"} {
		if e = os.Remove(filepath.Join(stage, name)); e != nil {
			return e
		}
	}
	if e = os.Remove(stage); e != nil {
		return e
	}
	return safefile.SyncDir(dir)
}
