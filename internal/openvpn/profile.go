package openvpn

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var hostnameLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ClientProfile assembles a single-file TCP profile. It contains a client
// private key and must be transferred and stored as a credential.
func ClientProfile(host string, port uint16, serverName string, caPEM, controlKey []byte, client Identity) ([]byte, error) {
	if port == 0 || !validEndpoint(host) || !commonName.MatchString(serverName) {
		return nil, errors.New("invalid OpenVPN endpoint or server identity")
	}
	ca, err := singleCertificate(caPEM)
	if err != nil || !ca.IsCA {
		return nil, errors.New("invalid OpenVPN trust anchor")
	}
	leaf, err := singleCertificate(client.CertPEM)
	if err != nil || leaf.IsCA || leaf.CheckSignatureFrom(ca) != nil ||
		!bytes.Equal(leaf.RawIssuer, ca.RawSubject) || len(leaf.ExtKeyUsage) != 1 ||
		leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return nil, errors.New("OpenVPN profile requires a client certificate from this CA")
	}
	keyBlock, rest := pem.Decode(client.KeyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("OpenVPN profile requires one PKCS#8 client key")
	}
	clientKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBlock.Bytes})
	if _, err := tls.X509KeyPair(client.CertPEM, clientKey); err != nil {
		return nil, errors.New("OpenVPN client certificate and key do not match")
	}
	cleanControlKey, err := inlineControlKey(controlKey)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	_, _ = fmt.Fprintf(&out, "client\ndev tun\nproto tcp-client\nnobind\nremote %s %d\n", host, port)
	_, _ = fmt.Fprintf(&out, "remote-cert-tls server\nverify-x509-name %s name\ntls-version-min 1.2\n", serverName)
	out.WriteString("data-ciphers AES-256-GCM:AES-128-GCM\nallow-compression no\n")
	for _, block := range []struct {
		name string
		data []byte
	}{
		{"ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})},
		{"cert", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})},
		{"key", clientKey}, {"tls-crypt", cleanControlKey},
	} {
		_, _ = fmt.Fprintf(&out, "<%s>\n", block.name)
		out.Write(block.data)
		_, _ = fmt.Fprintf(&out, "</%s>\n", block.name)
	}
	return out.Bytes(), nil
}

func validEndpoint(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == "" && !addr.IsUnspecified() && !addr.IsMulticast()
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !hostnameLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func singleCertificate(raw []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected a single certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func inlineControlKey(raw []byte) ([]byte, error) {
	const start = "-----BEGIN OpenVPN Static key V1-----"
	const end = "-----END OpenVPN Static key V1-----"
	if len(raw) > 4096 {
		return nil, errors.New("oversized OpenVPN control key")
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for len(lines) > 0 && strings.HasPrefix(strings.TrimSpace(lines[0]), "#") {
		lines = lines[1:]
	}
	if len(lines) != 18 || strings.TrimSpace(lines[0]) != start || strings.TrimSpace(lines[17]) != end {
		return nil, errors.New("invalid OpenVPN control key")
	}
	var key strings.Builder
	key.WriteString(start + "\n")
	for _, line := range lines[1:17] {
		line = strings.TrimSpace(line)
		if len(line) != 32 {
			return nil, errors.New("invalid OpenVPN control key line")
		}
		if _, err := hex.DecodeString(line); err != nil {
			return nil, errors.New("invalid OpenVPN control key encoding")
		}
		key.WriteString(line + "\n")
	}
	key.WriteString(end + "\n")
	return []byte(key.String()), nil
}
