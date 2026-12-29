package handlers

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/safefile"
)

const trustSignatureContext = "rovunet:slipstream-trust:v1\x00"

var signedTrustToken = regexp.MustCompile("^[0-9a-f]{32}$")

type trustSigner struct {
	Server string
	Origin string
	Seed   []byte
}

type trustEnvelope struct {
	Version  int       `json:"version"`
	KeyID    string    `json:"key_id"`
	Origin   string    `json:"origin"`
	Target   string    `json:"target_sha256"`
	Server   string    `json:"server_id"`
	Account  string    `json:"account_id"`
	Period   string    `json:"period_id"`
	Body     string    `json:"body_sha256"`
	Revision string    `json:"trust_revision"`
	Issued   time.Time `json:"issued_at"`
	Expires  time.Time `json:"expires_at"`
}

func validTrustOrigin(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && len(origin) <= 300 && u.Hostname() != "" &&
		u.User == nil && origin == "https://"+strings.ToLower(u.Host) && !strings.Contains(u.Host, "%")
}

func loadTrustSigner(cfg *config.Config) (trustSigner, error) {
	var key trustSigner
	raw, err := privateRevisionFile(cfg.Path() + ".trust-signing-key")
	if err != nil {
		return key, err
	}
	if json.Unmarshal(raw, &key) != nil || len(key.Seed) != ed25519.SeedSize ||
		key.Server != cfg.ServerID || !validTrustOrigin(key.Origin) {
		return key, errors.New("invalid trust signing identity")
	}
	return key, nil
}

func (key trustSigner) identity() (ed25519.PrivateKey, []byte, error) {
	private := ed25519.NewKeyFromSeed(key.Seed)
	public, err := x509.MarshalPKIXPublicKey(private.Public())
	return private, public, err
}

// TrustEnrollment creates a dedicated private key on first use and prints only
// the public enrollment data. The existing identity is never replaced here.
func TrustEnrollment(cfg *config.Config, origin string) ([]byte, error) {
	if !validTrustOrigin(origin) {
		return nil, errors.New("provide a lowercase HTTPS origin without a trailing slash")
	}
	lock, err := revisionLock(cfg, true)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if _, _, err = readRevision(cfg); err != nil {
		return nil, err
	}
	key, err := loadTrustSigner(cfg)
	if os.IsNotExist(err) {
		seed := make([]byte, ed25519.SeedSize)
		if _, err = rand.Read(seed); err != nil {
			return nil, err
		}
		key = trustSigner{Server: cfg.ServerID, Origin: origin, Seed: seed}
		raw, marshalErr := json.Marshal(key)
		if marshalErr != nil {
			return nil, marshalErr
		}
		err = safefile.Write(cfg.Path()+".trust-signing-key", raw, 0600)
	}
	if err != nil {
		return nil, err
	}
	if key.Origin != origin {
		return nil, errors.New("trust signing identity is enrolled for another origin")
	}
	_, public, err := key.identity()
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{
		"origin": key.Origin, "server_id": key.Server, "key_id": digest(public),
		"spki": base64.StdEncoding.EncodeToString(public),
	})
}

func renderSignedTrust(cfg *config.Config, u config.UserConfig) ([]byte, string, string, error) {
	key, err := loadTrustSigner(cfg)
	if os.IsNotExist(err) {
		body, err := buildSubscriptionTrust(cfg, u)
		return body, "", "", err
	}
	if err != nil {
		return nil, "", "", err
	}
	if !signedTrustToken.MatchString(u.SubToken) {
		body, err := buildSubscriptionTrust(cfg, u)
		return body, "", "", err
	}
	lock, err := revisionLock(cfg, true)
	if err != nil {
		return nil, "", "", err
	}
	defer lock.Close()
	if err = cfg.VerifyCurrentSnapshot(); err != nil {
		return nil, "", "", err
	}
	registry, before, err := readRevision(cfg)
	if err != nil {
		return nil, "", "", err
	}
	body, err := buildSubscriptionTrust(cfg, u)
	if err != nil {
		return nil, "", "", err
	}
	hash := digest(body)
	scope := digest([]byte(cfg.ServerID + "/" + u.AccountID + "/" + u.PeriodID))
	rec, ok := registry.Records[scope]
	if !ok {
		return nil, "", "", errors.New("account status revision missing")
	}
	if rec.TrustHash != hash {
		if rec.TrustRevision == math.MaxInt64 {
			return nil, "", "", errors.New("trust revision overflow")
		}
		rec.TrustRevision++
		rec.TrustHash = hash
		registry.Records[scope] = rec
		if err = persistRevision(cfg, before, registry); err != nil {
			return nil, "", "", err
		}
	}
	private, public, err := key.identity()
	if err != nil {
		return nil, "", "", err
	}
	now := time.Now().UTC().Truncate(time.Second)
	envelope, err := json.Marshal(trustEnvelope{
		Version: 1, KeyID: digest(public), Origin: key.Origin,
		Target: digest([]byte("/v2/sub/" + u.SubToken + ".trust.json")), Server: cfg.ServerID,
		Account: u.AccountID, Period: u.PeriodID, Body: hash,
		Revision: strconv.FormatInt(rec.TrustRevision, 10), Issued: now, Expires: now.Add(15 * time.Minute),
	})
	if err != nil {
		return nil, "", "", err
	}
	signature := ed25519.Sign(private, append([]byte(trustSignatureContext), envelope...))
	return body, base64.RawURLEncoding.EncodeToString(envelope), base64.RawURLEncoding.EncodeToString(signature), nil
}
