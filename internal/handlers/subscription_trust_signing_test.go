package handlers

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/config"
)

func TestSignedSlipstreamTrustIsolatesBackendAndAdvancesRevision(t *testing.T) {
	cfg := fixture16(t)
	_, path, certificate := trustFixture25(t)
	independent := filepath.Join(t.TempDir(), "ssh.pem")
	ok16(t, os.WriteFile(independent, certificate, 0600))
	cfg.Tunnels = append(cfg.Tunnels, config.TunnelConfig{
		Tag: "slipstream-socks", Transport: config.TransportSlipstream, Backend: config.BackendSOCKS,
		Domain: "socks.example.test", Enabled: true, Slipstream: &config.SlipstreamConfig{Cert: path},
	}, config.TunnelConfig{
		Tag: "slipstream-ssh", Transport: config.TransportSlipstream, Backend: config.BackendSSH,
		Domain: "ssh.example.test", Enabled: true, Slipstream: &config.SlipstreamConfig{Cert: independent},
	})
	ok16(t, cfg.Save())
	ok16(t, InitializeV2Authority(cfg))
	cfg, err := config.LoadFrom(cfg.Path())
	ok16(t, err)
	server := httptest.NewTLSServer(SubscriptionMetadataHandler(ResolveV2FromConfig(cfg.Path(), nil, "")))
	defer server.Close()
	token := cfg.Users[0].SubToken
	target := "/v2/sub/" + token + ".trust.json"
	enrollment, err := TrustEnrollment(cfg, server.URL)
	ok16(t, err)
	again, err := TrustEnrollment(cfg, server.URL)
	ok16(t, err)
	if string(enrollment) != string(again) {
		t.Fatal("identity changed on repeat enrollment")
	}
	if _, err := TrustEnrollment(cfg, "https://other.example.test"); err == nil {
		t.Fatal("identity silently rebound")
	}
	var document map[string]string
	ok16(t, json.Unmarshal(enrollment, &document))
	der, err := base64.StdEncoding.DecodeString(document["spki"])
	ok16(t, err)
	key, err := x509.ParsePKIXPublicKey(der)
	ok16(t, err)
	read := func(revision string, profiles ...string) {
		t.Helper()
		response, err := server.Client().Get(server.URL + target)
		ok16(t, err)
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("trust HTTPS status %d", response.StatusCode)
		}
		body, err := io.ReadAll(response.Body)
		ok16(t, err)
		raw, err := base64.RawURLEncoding.DecodeString(response.Header.Get("Rovunet-Trust-Envelope"))
		ok16(t, err)
		sig, err := base64.RawURLEncoding.DecodeString(response.Header.Get("Rovunet-Trust-Signature"))
		ok16(t, err)
		message := append([]byte("rovunet:slipstream-trust:v1\x00"), raw...)
		public := key.(ed25519.PublicKey)
		if !ed25519.Verify(public, message, sig) {
			t.Fatal("invalid contract signature")
		}
		message[len(message)-1] ^= 1
		if ed25519.Verify(public, message, sig) {
			t.Fatal("tampered envelope verified")
		}
		var env trustEnvelope
		ok16(t, json.Unmarshal(raw, &env))
		u := cfg.Users[0]
		if env.Version != 1 || env.KeyID != digest(der) || env.Origin != server.URL ||
			env.Body != digest(body) || env.Target != digest([]byte(target)) || env.Revision != revision ||
			env.Server != cfg.ServerID || env.Account != u.AccountID || env.Period != u.PeriodID ||
			env.Expires.Before(time.Now()) || env.Expires.Sub(env.Issued) > time.Hour {
			t.Fatal("envelope binding did not match Android")
		}
		var trust subscriptionTrust
		ok16(t, json.Unmarshal(body, &trust))
		if len(profiles) != len(trust.Items) {
			t.Fatalf("expected %d certificates, got %d", len(profiles), len(trust.Items))
		}
		for i, profile := range profiles {
			if trust.Items[i].Profile != profile {
				t.Fatal("wrong surviving profile")
			}
		}
	}
	// Simulate the last signed trust hash of an installed pre-retirement
	// version. Its revision must advance once, then remain stable even if
	// the old certificate files disappear or change.
	read("1") // establish the account's status/revision record first
	registry, before, err := readRevision(cfg)
	ok16(t, err)
	u := cfg.Users[0]
	scope := digest([]byte(cfg.ServerID + "/" + u.AccountID + "/" + u.PeriodID))
	rec, ok := registry.Records[scope]
	if !ok { t.Fatal("missing account revision") }
	oldItem, err := publicSlipCertificate(path, time.Now())
	ok16(t, err)
	oldItem.Profile, oldItem.Domain = "slipstream-socks", "socks.example.test"
	oldSSH := oldItem
	oldSSH.Profile, oldSSH.Domain = "slipstream-ssh", "ssh.example.test"
	oldBody, err := json.MarshalIndent(subscriptionTrust{Version:1, Server:cfg.ServerID, Account:u.AccountID, Period:u.PeriodID, Items:[]subscriptionTrustItem{oldItem,oldSSH}}, "", "  ")
	ok16(t, err)
	rec.TrustHash = digest(oldBody)
	rec.TrustRevision = 4
	registry.Records[scope] = rec
	ok16(t, persistRevision(cfg, before, registry))
	read("5")
	ok16(t, os.WriteFile(path, []byte("invalid certificate"), 0600))
	read("5")
	ok16(t, os.Remove(independent))
	read("5")
	ok16(t, os.WriteFile(path, certificate, 0600))
	read("5")
}
