package openvpn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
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
	if err != nil || !bytes.HasPrefix(raw, []byte(subscriptionPrefix)) || !validSubscription(cfg, u) {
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
	ep, err := s.Endpoint()
	if err != nil {
		return ""
	}
	ca, err := s.read("ca.pem")
	if err != nil {
		return ""
	}
	control, err := s.read("tls-crypt.key")
	if err != nil {
		return ""
	}
	leaf := block(profile, "cert")
	cert, err := singleCertificate(leaf)
	if err != nil || cert.Subject.CommonName != name || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return ""
	}
	canonical, err := ClientProfile(ep.Host, ep.Port, serverName, ca, control, Identity{CertPEM: leaf, KeyPEM: block(profile, "key")})
	if err != nil || !bytes.Equal(profile, canonical) {
		return ""
	}
	return "ovpn://" + base64.StdEncoding.EncodeToString(canonical) + "#OpenVPN%20TCP"
}
