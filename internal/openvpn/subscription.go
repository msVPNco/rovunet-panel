package openvpn

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/geocountry"
)

const SubscriptionID = "managed-openvpn-tcp"
const subscriptionPrefix = "# rovunet-private-v1 "

// The opt-in is committed atomically with the private reference profile.
// Never turn a previously issued standalone credential into a subscription.
func marker(cfg *config.Config, u config.UserConfig) string {
	return fmt.Sprintf("%s%x\n", subscriptionPrefix, sha256.Sum256([]byte(cfg.ServerID+"\x00"+u.Username+"\x00"+u.AccountID+u.PeriodID+u.SubToken)))
}
func validSubscription(cfg *config.Config, u config.UserConfig) bool {
	for _, other := range cfg.Users {
		if other.SubToken == u.SubToken && other.AccountID != u.AccountID {
			return false
		}
	}
	for _, other := range cfg.Archived {
		if other.SubToken == u.SubToken {
			return false
		}
	}
	return !cfg.Warp.Enabled && len(u.SubToken) == 32 && len(cfg.ServerID) == 32 &&
		panelPrincipal.MatchString(cfg.ServerID+u.SubToken) && cfg.ValidateSubscriptionTokens() == nil
}

func block(raw []byte, tag string) []byte {
	_, tail, ok := bytes.Cut(raw, []byte("\n<"+tag+">\n"))
	if !ok {
		return nil
	}
	body, _, ok := bytes.Cut(tail, []byte("</"+tag+">\n"))
	if !ok {
		return nil
	}
	return body
}

// SubscriptionLink only reads existing opt-ins. Never copy arbitrary local profile
// directives into a remote feed, or mint credentials during a status refresh.
func (s Store) SubscriptionLink(cfg *config.Config, u config.UserConfig) string {
	if s.Config == "" || s.Config != cfg.Path() || config.ValidateUsername(u.Username) != nil {
		return ""
	}
	raw, err := s.read(u.Username + ".ovpn")
	if err != nil || !bytes.HasPrefix(raw, []byte(subscriptionPrefix)) || s.revoked(u) || !validSubscription(cfg, u) {
		return ""
	}
	profile, ok := bytes.CutPrefix(raw, []byte(marker(cfg, u)))
	if !ok {
		return ""
	}
	name := u.AccountID + u.PeriodID
	current := eligibleAccount(cfg, name)
	if current == nil || current.Username != u.Username || current.SubToken != u.SubToken {
		return ""
	}
	now := time.Now()
	if _, err = s.serverExpiry(now); err != nil {
		return ""
	}
	leaf, err := s.canonicalProfile(profile)
	if err != nil || leaf.Subject.CommonName != name || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return ""
	}
	// Only the display fragment may change when the server country is refreshed.
	label := geocountry.Label(geocountry.Current(cfg.Path(), cfg.ServerID, now), "OpenVPN TCP")
	return "ovpn://" + base64.StdEncoding.EncodeToString(profile) + "#" + url.PathEscape(label)
}

// canonicalProfile admits only the format this panel issues with the current
// endpoint and control material. It never trusts a locally edited directive.
func (s Store) canonicalProfile(profile []byte) (*x509.Certificate, error) {
	ep, err := s.Endpoint()
	if err != nil {
		return nil, err
	}
	ca, err := s.read("ca.pem")
	if err != nil {
		return nil, err
	}
	control, err := s.read("tls-crypt.key")
	if err != nil {
		return nil, err
	}
	leafPEM := block(profile, "cert")
	leaf, err := singleCertificate(leafPEM)
	if err != nil {
		return nil, err
	}
	issuer, err := singleCertificate(ca)
	if err != nil || leaf.CheckSignatureFrom(issuer) != nil {
		return nil, errors.New("invalid OpenVPN client issuer")
	}
	canonical, err := ClientProfile(ep.Host, ep.Port, serverName, ca, control, Identity{CertPEM: leafPEM, KeyPEM: block(profile, "key")})
	if err != nil || !bytes.Equal(profile, canonical) {
		return nil, errors.New("non-canonical OpenVPN profile")
	}
	return leaf, nil
}
