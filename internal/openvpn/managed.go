package openvpn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
)

// Keep CA and server keys private. Only an explicitly enrolled subscription leaf
// may be delivered through its own private subscription.
// Only an administrator can opt in. The server reads the leaf, not ca.key.
const StateDir = "/var/lib/rovunet-openvpn"
const serverName = "rovunet-openvpn"

type Store struct {
	Dir, Config string
}

type Endpoint struct {
	Host string
	Port uint16
}

func (s Store) file(name string) string { return filepath.Join(s.Dir, name) }

func private(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 ||
		(directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
		return errors.New("unsafe OpenVPN state owner, type or permissions")
	}
	return nil
}

func (s Store) read(name string) ([]byte, error) {
	if err := private(s.Dir, true); err != nil {
		return nil, err
	}
	path := s.file(name)
	if err := private(path, false); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func (s Store) Endpoint() (Endpoint, error) {
	var ep Endpoint
	raw, err := s.read("endpoint.json")
	if err != nil {
		return ep, err
	}
	if json.Unmarshal(raw, &ep) != nil || !validEndpoint(ep.Host) || ep.Port == 0 {
		return Endpoint{}, errors.New("invalid OpenVPN endpoint")
	}
	return ep, nil
}

// Init stages a complete instance next to its final location. Never replace
// an existing trust root, even if a concurrent initialization wins.
func (s Store) Init(ep Endpoint) error {
	if !validEndpoint(ep.Host) || ep.Port == 0 {
		return errors.New("invalid OpenVPN host or port")
	}
	if _, err := os.Lstat(s.Dir); !os.IsNotExist(err) {
		return errors.New("OpenVPN state exists or is inaccessible")
	}
	dir, err := os.MkdirTemp(filepath.Dir(s.Dir), ".openvpn-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	start := time.Now().UTC().Add(-5 * time.Minute)
	ca, err := NewAuthority(start, 10*365*24*time.Hour)
	if err != nil {
		return err
	}
	server, err := ca.IssueServer(serverName, start, start.Add(2*365*24*time.Hour))
	if err != nil {
		return err
	}
	key, err := x509.MarshalPKCS8PrivateKey(ca.key)
	if err != nil {
		return err
	}
	var control strings.Builder
	control.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	for range 16 {
		line := make([]byte, 16)
		if _, err = rand.Read(line); err != nil {
			return err
		}
		fmt.Fprintf(&control, "%x\n", line)
	}
	control.WriteString("-----END OpenVPN Static key V1-----\n")
	endpoint, err := json.Marshal(ep)
	if err != nil {
		return err
	}
	for name, raw := range map[string][]byte{
		"ca.pem": ca.CertificatePEM(), "ca.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
		"server.pem": server.CertPEM, "server.key": server.KeyPEM, "tls-crypt.key": []byte(control.String()), "endpoint.json": endpoint,
	} {
		if err = safefile.Write(filepath.Join(dir, name), raw, 0600); err != nil {
			return err
		}
	}
	if err = os.Rename(dir, s.Dir); err != nil {
		return err
	}
	return syncDir(filepath.Dir(s.Dir))
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (s Store) authority() (*Authority, error) {
	raw, err := s.read("ca.pem")
	if err != nil {
		return nil, err
	}
	ca, err := singleCertificate(raw)
	if err != nil || !ca.IsCA || ca.CheckSignatureFrom(ca) != nil {
		return nil, errors.New("invalid OpenVPN CA")
	}
	raw, err = s.read("ca.key")
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errors.New("invalid OpenVPN CA key")
	}
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := value.(*ecdsa.PrivateKey)
	if err != nil || !ok || !key.PublicKey.Equal(ca.PublicKey) {
		return nil, errors.New("OpenVPN CA key mismatch")
	}
	return &Authority{cert: ca, key: key}, nil
}

// The private copy of each .ovpn is the single source of authorization.
// Replacing it atomically rotates the permitted leaf. Removing it revokes it.
func (s Store) Issue(username string) (string, error) {
	return s.issueManually(username, false)
}

func (s Store) IssueSubscription(username string) (string, error) {
	return s.issueManually(username, true)
}

func (s Store) issueManually(username string, enroll bool) (path string, err error) {
	err = s.lockProfiles(func() error {
		var err error
		path, err = s.issue(username, enroll)
		if err != nil {
			return err
		}
		cfg, err := config.LoadFrom(s.Config)
		if err != nil {
			return err
		}
		u := cfg.GetUser(username)
		if u == nil {
			return errPanelClientDenied
		}
		if err := os.Remove(s.file(revokedFilename(*u))); err != nil && !os.IsNotExist(err) {
			return err
		}
		return syncDir(s.Dir)
	})
	return path, err
}

func (s Store) issue(username string, enroll bool) (string, error) {
	if config.ValidateUsername(username) != nil {
		return "", errPanelClientDenied
	}
	ep, err := s.Endpoint()
	if err != nil {
		return "", err
	}
	cfg, err := config.LoadFrom(s.Config)
	if err != nil {
		return "", errPanelClientDenied
	}
	u := cfg.GetUser(username)
	if u == nil {
		return "", errPanelClientDenied
	}
	now := time.Now().UTC()
	if _, err = s.serverExpiry(now); err != nil {
		return "", err
	}
	ca, err := s.authority()
	if err != nil {
		return "", err
	}
	start := now.Add(-5 * time.Minute)
	if start.Before(ca.cert.NotBefore) {
		start = ca.cert.NotBefore
	}
	client, err := ca.IssuePanelClient(s.Config, u.AccountID, u.PeriodID, start, now.Add(90*24*time.Hour))
	if err != nil {
		return "", err
	}
	control, err := s.read("tls-crypt.key")
	if err != nil {
		return "", err
	}
	profile, err := ClientProfile(ep.Host, ep.Port, serverName, ca.CertificatePEM(), control, client)
	if err != nil {
		return "", err
	}
	if err = cfg.VerifyCurrentSnapshot(); err != nil {
		return "", err
	}
	if enroll {
		if !validSubscription(cfg, *u) {
			return "", errPanelClientDenied
		}
		profile = append([]byte(marker(cfg, *u)), profile...)
	}
	path := s.file(username + ".ovpn")
	if err = safefile.Write(path, profile, 0600); err != nil {
		return "", err
	}
	return path, nil
}

func (s Store) Revoke(username string) error {
	if err := config.ValidateUsername(username); err != nil {
		return err
	}
	return s.lockProfiles(func() error {
		cfg, err := config.LoadFrom(s.Config)
		if err != nil {
			return err
		}
		u := cfg.GetUser(username)
		if u == nil || !panelPrincipal.MatchString(u.AccountID+u.PeriodID) {
			return errPanelClientDenied
		}
		if err := safefile.Write(s.file(revokedFilename(*u)), nil, 0600); err != nil {
			return err
		}
		if err := os.Remove(s.file(username + ".ovpn")); err != nil && !os.IsNotExist(err) {
			return err
		}
		return syncDir(s.Dir)
	})
}

func (s Store) authorized(cfg *config.Config, name, fingerprint string, now time.Time) bool {
	u := eligibleAccount(cfg, name)
	if u == nil || s.revoked(*u) {
		return false
	}
	raw, err := s.read(u.Username + ".ovpn")
	if err != nil {
		return false
	}
	if bytes.HasPrefix(raw, []byte(subscriptionPrefix)) && (!validSubscription(cfg, *u) || !bytes.HasPrefix(raw, []byte(marker(cfg, *u)))) {
		return false
	}
	_, rest, ok := bytes.Cut(raw, []byte("\n<cert>\n"))
	if !ok {
		return false
	}
	data, _, ok := bytes.Cut(rest, []byte("</cert>\n"))
	if !ok {
		return false
	}
	cert, err := singleCertificate(data)
	if err != nil || cert.Subject.CommonName != name || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return false
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]) == fingerprint
}
