// Package coreplan produces reviewable Xray server configs and portable client
// profiles. It never installs services or opens firewall ports.
package coreplan

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
 "path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/msVPNco/rovunet-panel/internal/protocols"
)

type Options struct {
	QuotaBridge   *NativeQuotaBridge `json:"quotaBridge,omitempty"`
	QuotaClients  map[string]string  `json:"-"`
	Protocol      string             `json:"protocol"`
	Host          string             `json:"host"`
	SNI           string             `json:"sni"`
	Cert          string             `json:"cert,omitempty"`
	Key           string             `json:"key,omitempty"`
	RealityTarget string             `json:"realityTarget,omitempty"`
	Port          int                `json:"port"`
	Devices       int                `json:"-"`
	// CoreName is the name the core is installed under. It is not stored; it
	// only lets a second core of the same protocol (reality2) name its links
	// apart from the first.
	CoreName string `json:"-"`
	Subnet   string `json:"subnet,omitempty"`
	Egress   string `json:"egress,omitempty"`
	// DedicatedXray keeps automatic setup's new protocols off the legacy engine.
	DedicatedXray bool `json:"dedicatedXray,omitempty"`
	// HysteriaSalamander masks Hy2 datagrams. It is opt-in for existing
	// installations; both the server and refreshed clients must use it.
	HysteriaSalamander bool `json:"hysteriaSalamander,omitempty"`
	// Distinguish an operator's explicit plain-mode choice from old options
	// that predate the automatic Salamander migration.
	HysteriaObfsConfigured bool `json:"hysteriaObfsConfigured,omitempty"`
}

// linkLabel is the protocol part of a client link's name: the protocol, or the
// core's own name when that name extends it ("reality2"), so two cores of one
// protocol do not give a user two links with the same name. Cores named
// otherwise ("hy2", "xh") keep the protocol, as their links always had.
func (o Options) linkLabel() string {
	if o.CoreName != o.Protocol && strings.HasPrefix(o.CoreName, o.Protocol) {
		return o.CoreName
	}
	return o.Protocol
}

// State is what must stay the same across regenerations of one core, so that
// adding or removing a client never changes another client's configuration:
// the server keys and paths, the seed client credentials are derived from,
// and each WireGuard client's address.
type State struct {
	ServerPrivate   string            `json:"serverPrivate"` // X25519, standard base64
	ShortID         string            `json:"shortId"`
	Path            string            `json:"path"`
	Seed            string            `json:"seed"` // hex, 32 bytes
	WGAddrs         map[string]string `json:"wgAddrs,omitempty"`
	VLESSDecryption string            `json:"vlessDecryption,omitempty"`
	VLESSEncryption string            `json:"vlessEncryption,omitempty"`
	AWG             *AWGObfuscation   `json:"awg,omitempty"`
	// APIPort is the loopback port of the core's Xray statistics API, used to
	// count each user's traffic (REALITY and XHTTP). 0 means none.
	APIPort    int    `json:"apiPort,omitempty"`
	APISocket  string `json:"apiSocket,omitempty"`
	ApplyError string `json:"applyError,omitempty"`
	// Paused is set while no user may use this core, so it is stopped. It is
	// not the operator switching the core off: the next allowed user starts it.
	Paused   bool `json:"paused,omitempty"`
	Disabled bool `json:"disabled,omitempty"`
	// Revocation is why a user's access to this core could not be taken away
	// yet; empty when nothing is pending. It is retried on every limits run.
	Revocation string `json:"revocation,omitempty"`
}

// Metered reports whether a protocol's per-user traffic can be read from Xray.
func Metered(protocol string) bool { return protocols.Metered(protocol) }

// Client is one credential holder. Secret takes part in the derivation, so a
// changed password revokes the client's previous credentials.
type Client struct {
	Name, Secret string
}

// NewState creates fresh server keys and a fresh seed.
func NewState() (State, error) {
	private, _, err := keypair()
	if err != nil {
		return State{}, err
	}
	sid, err := token(8)
	if err != nil {
		return State{}, err
	}
	pathToken, err := token(12)
	if err != nil {
		return State{}, err
	}
	seed, err := token(32)
	if err != nil {
		return State{}, err
	}
	return State{ServerPrivate: private, ShortID: sid, Path: "/" + pathToken, Seed: seed}, nil
}

// derive returns n bytes bound to the core's seed, the protocol and the client.
func (st *State) derive(protocol string, c Client, n int) ([]byte, error) {
	seed, err := hex.DecodeString(st.Seed)
	if err != nil || len(seed) == 0 {
		return nil, fmt.Errorf("invalid core state seed")
	}
	m := hmac.New(sha256.New, seed)
	m.Write([]byte(protocol + "\x00" + c.Name + "\x00" + c.Secret))
	return m.Sum(nil)[:n], nil
}

// assignWGAddrs keeps every existing client's address and gives new clients
// the lowest free one, so addresses never move between clients.
func (st *State) assignWGAddrs(clients []Client) error {
	if st.WGAddrs == nil {
		st.WGAddrs = map[string]string{}
	}
	want := map[string]bool{}
	for _, c := range clients {
		want[c.Name] = true
	}
	used := map[string]bool{}
	for name, addr := range st.WGAddrs {
		if !want[name] {
			delete(st.WGAddrs, name)
			continue
		}
		used[addr] = true
	}
	names := make([]string, 0, len(clients))
	for _, c := range clients {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	next := 2
	for _, name := range names {
		if _, ok := st.WGAddrs[name]; ok {
			continue
		}
		for ; next < 65534; next++ {
			a := fmt.Sprintf("10.77.%d.%d", next/256, next%256)
			if !used[a] && next%256 != 0 && next%256 != 255 {
				st.WGAddrs[name] = a
				used[a] = true
				next++
				break
			}
		}
		if _, ok := st.WGAddrs[name]; !ok {
			return fmt.Errorf("no free WireGuard address")
		}
	}
	return nil
}

type Bundle struct {
	Server    json.RawMessage
	Clients   []string
	Extension string
}
type object = map[string]any

func token(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func keypair() (string, string, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// Generate makes a one-off bundle with o.Devices random credentials.
func Generate(o Options) (Bundle, error) {
	if o.Devices < 1 || o.Devices > 1000 {
		return Bundle{}, fmt.Errorf("host, port 1..65535 and devices 1..1000 required")
	}
	st, err := NewState()
	if err != nil {
		return Bundle{}, err
	}
	clients := make([]Client, o.Devices)
	for i := range clients {
		secret, err := token(16)
		if err != nil {
			return Bundle{}, err
		}
		clients[i] = Client{Name: fmt.Sprintf("device-%03d", i+1), Secret: secret}
	}
	return GenerateFor(o, &st, clients)
}

var (
	// markdownLink matches [text](url), which chat apps and browsers paste in
	// place of a bare domain name.
	markdownLink = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	hostName     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
)

// cleanHost turns a pasted [name](link) into name and trims spaces and quotes.
func cleanHost(s string) string {
	s = strings.TrimSpace(markdownLink.ReplaceAllString(s, "$1"))
	return strings.Trim(s, "\"'`<> ")
}

// Normalize repairs hostnames in o that were pasted as markdown links.
func Normalize(o *Options) {
	o.Host = cleanHost(o.Host)
	o.SNI = cleanHost(o.SNI)
	o.RealityTarget = cleanHost(o.RealityTarget)
}

// validHost reports whether s is an IP address or a dotted domain name.
func validHost(s string) bool {
	return net.ParseIP(s) != nil || hostName.MatchString(s)
}

// Validate checks the options a core is generated from. It first repairs
// hostnames pasted as markdown links.
func Validate(o *Options) error {
	Normalize(o)
	if o.HysteriaSalamander && o.Protocol != "hysteria2" {
		return fmt.Errorf("Salamander is supported only for hysteria2")
	}
	if o.Port < 1 || o.Port > 65535 || o.Host == "" {
		return fmt.Errorf("host, port 1..65535 and devices 1..1000 required")
	}
	if !validHost(o.Host) {
		return fmt.Errorf("invalid host %q: use the server's public IP address or its domain name", o.Host)
	}
	if o.SNI != "" && !validHost(o.SNI) {
		return fmt.Errorf("invalid server name %q: use a domain name such as www.example.com", o.SNI)
	}
	if _, err := url.ParseRequestURI("https://" + net.JoinHostPort(o.Host, strconv.Itoa(o.Port))); err != nil {
		return fmt.Errorf("invalid host")
	}
	switch o.Protocol {
	case "reality", "xhttp", "hysteria2", "wireguard", "ss2022", "ss2022-aes128", "ss-aead-chacha20", "trojan", "vlessenc", "amneziawg", "tlsvision", "xhttp-reality", "anytls", "tuic", "mieru-tcp", "mieru-udp", "trusttunnel", "trusttunnel-quic":
	default:
		return fmt.Errorf("unsupported protocol")
	}
	if o.SNI == "" {
		o.SNI = o.Host
	}
	if (o.Protocol == "xhttp" || o.Protocol == "hysteria2" || o.Protocol == "trojan" || o.Protocol == "tlsvision" || o.Protocol == "anytls" || o.Protocol == "tuic" || protocols.IsTrustTunnel(o.Protocol)) && (o.Cert == "" || o.Key == "") {
		return fmt.Errorf("TLS certificate and key paths required")
	}
	if protocols.IsTrustTunnel(o.Protocol) {
  for _,p := range []string{o.Cert,o.Key}{
   if !TrustTLSPath(p){return fmt.Errorf("TrustTunnel requires a canonical absolute certificate/key path with safe characters")}
  }
 }
 if protocols.IsTrustTunnel(o.Protocol) && o.QuotaBridge != nil {
  return fmt.Errorf("TrustTunnel is not eligible for shared or finite quota")
 }
 if o.Protocol == "reality" || o.Protocol == "xhttp-reality" {
		th, tp, err := net.SplitHostPort(o.RealityTarget)
		if err != nil || !validHost(th) {
			return fmt.Errorf("REALITY target %q must be a domain and port such as www.example.com:443", o.RealityTarget)
		}
		if n, err := strconv.Atoi(tp); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("REALITY target %q has an invalid port", o.RealityTarget)
		}
	}
	if o.Protocol == "amneziawg" {
		if o.Subnet == "" {
			o.Subnet = "10.203.72.0/24"
		}
		ip, block, err := net.ParseCIDR(o.Subnet)
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("AmneziaWG needs an IPv4 /24 subnet")
		}
		ones, bits := block.Mask.Size()
		if ones != 24 || bits != 32 || !ip.Equal(block.IP) {
			return fmt.Errorf("AmneziaWG needs a canonical IPv4 /24 subnet")
		}
		if o.Egress != "" && !regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`).MatchString(o.Egress) {
			return fmt.Errorf("invalid egress interface")
		}
	}
	return nil
}

// GenerateFor builds the server config and one client profile per client,
// in order, from st. It is deterministic for the same options, state and
// clients; st's WireGuard addresses are updated for the client set.
func GenerateFor(o Options, st *State, clients []Client) (Bundle, error) {
	if err := Validate(&o); err != nil {
		return Bundle{}, err
	}
	if Supplemental(o.Protocol) {
		return generateSupplemental(o, st, clients)
	}
	if o.Protocol == "amneziawg" {
		return generateAWG(o, st, clients)
	}
	if o.Protocol == "vlessenc" && st.VLESSDecryption == "" {
		key, err := mlkem.GenerateKey768()
		if err != nil {
			return Bundle{}, err
		}
		st.VLESSDecryption = "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(key.Bytes())
		st.VLESSEncryption = "mlkem768x25519plus.native.1rtt." + base64.RawURLEncoding.EncodeToString(key.EncapsulationKey().Bytes())
	}
	private, err := ecdh.X25519().NewPrivateKey(mustDecode(st.ServerPrivate))
	if err != nil {
		return Bundle{}, fmt.Errorf("invalid core state key: %w", err)
	}
	serverPrivate := st.ServerPrivate
	serverPublic := base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	sid, path := st.ShortID, st.Path
	if o.Protocol == "wireguard" {
		if err := st.assignWGAddrs(clients); err != nil {
			return Bundle{}, err
		}
	}
	inbound := object{"listen": "0.0.0.0", "port": o.Port, "tag": "proxy"}
	stream := object{}
	users := []object{}
	profiles := []string{}
	extension := "txt"
	peers := []object{}
	ssMethod, ssKeySize, ssHasServerKey := shadowsocksCipher(o.Protocol)
	ssServerPassword := ""
	if ssHasServerKey {
		// Keep the original ss2022-server derivation unchanged for AES-256.
		master, err := st.derive(o.Protocol+"-server", Client{}, ssKeySize)
		if err != nil {
			return Bundle{}, err
		}
		ssServerPassword = base64.StdEncoding.EncodeToString(master)
	}
	obfsPassword := ""
	if o.HysteriaSalamander {
		key, err := st.derive("hysteria2-salamander", Client{}, 32)
		if err != nil {
			return Bundle{}, err
		}
		obfsPassword = base64.RawURLEncoding.EncodeToString(key)
	}
	for _, c := range clients {
		name := fmt.Sprintf("Rovunet-%s-%s", o.linkLabel(), c.Name)
		q := url.Values{}
		var scheme, credential string
		switch o.Protocol {
		case "reality", "xhttp", "vlessenc":
			b, err := st.derive(o.Protocol, c, 16)
			if err != nil {
				return Bundle{}, err
			}
			b[6] = b[6]&0x0f | 0x40 // RFC 4122 version 4 layout
			b[8] = b[8]&0x3f | 0x80
			raw := hex.EncodeToString(b)
			id := raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:]
			u := object{"id": id, "email": c.Name} // email names the user in Xray's statistics
			q.Set("encryption", "none")
			q.Set("sni", o.SNI)
			q.Set("fp", "chrome")
			if o.Protocol == "vlessenc" {
				q = url.Values{"encryption": {st.VLESSEncryption}, "type": {"tcp"}, "security": {"none"}}
			} else if o.Protocol == "reality" {
				u["flow"] = "xtls-rprx-vision"
				q.Set("flow", "xtls-rprx-vision")
				q.Set("type", "tcp")
				q.Set("security", "reality")
				q.Set("pbk", base64.RawURLEncoding.EncodeToString(mustDecode(serverPublic)))
				q.Set("sid", sid)
			} else {
				q.Set("type", "xhttp")
				q.Set("security", "tls")
				q.Set("path", path)
				q.Set("host", o.SNI)
				q.Set("mode", "auto")
			}
			users = append(users, u)
			scheme = "vless"
			credential = id
		case "trojan":
			b, err := st.derive(o.Protocol, c, 32)
			if err != nil {
				return Bundle{}, err
			}
			credential = base64.RawURLEncoding.EncodeToString(b)
			users = append(users, object{"password": credential, "email": c.Name})
			scheme = "trojan"
			q = url.Values{"type": {"tcp"}, "security": {"tls"}, "sni": {o.SNI}, "alpn": {"http/1.1"}}
		case "ss2022", "ss2022-aes128", "ss-aead-chacha20":
			key, err := st.derive(o.Protocol, c, ssKeySize)
			if err != nil {
				return Bundle{}, err
			}
			password := base64.StdEncoding.EncodeToString(key)
			user := object{"password": password, "email": c.Name}
			clientPassword := password
			if ssHasServerKey {
				clientPassword = ssServerPassword + ":" + password
			} else {
				user["method"] = ssMethod
			}
			users = append(users, user)
			credential = base64.RawURLEncoding.EncodeToString([]byte(ssMethod + ":" + clientPassword))
			scheme = "ss"
		case "hysteria2":
			b, err := st.derive(o.Protocol, c, 24)
			if err != nil {
				return Bundle{}, err
			}
			credential = hex.EncodeToString(b)
			users = append(users, object{"auth": credential})
			scheme = "hysteria2"
			q.Set("sni", o.SNI)
			if obfsPassword != "" {
				q.Set("obfs", "salamander")
				q.Set("obfs-password", obfsPassword)
			}
		case "wireguard":
			b, err := st.derive(o.Protocol, c, 32)
			if err != nil {
				return Bundle{}, err
			}
			k, err := ecdh.X25519().NewPrivateKey(b)
			if err != nil {
				return Bundle{}, err
			}
			private := base64.StdEncoding.EncodeToString(k.Bytes())
			public := base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
			address := st.WGAddrs[c.Name]
			peers = append(peers, object{"publicKey": public, "allowedIPs": []string{address + "/32"}})
			profiles = append(profiles, fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = 1.1.1.1\nMTU = 1280\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n", private, address, serverPublic, net.JoinHostPort(o.Host, strconv.Itoa(o.Port))))
			continue
		}
		link := url.URL{Scheme: scheme, User: url.User(credential), Host: net.JoinHostPort(o.Host, strconv.Itoa(o.Port)), RawQuery: q.Encode(), Fragment: name}
		profiles = append(profiles, link.String())
	}
	switch o.Protocol {
	case "vlessenc":
		inbound["protocol"] = "vless"
		inbound["settings"] = object{"clients": users, "decryption": st.VLESSDecryption}
		stream = object{"network": "raw", "security": "none"}
	case "trojan":
		inbound["protocol"] = "trojan"
		inbound["settings"] = object{"clients": users}
		stream = object{"network": "raw", "security": "tls"}
	case "ss2022", "ss2022-aes128", "ss-aead-chacha20":
		inbound["protocol"] = "shadowsocks"
		settings := object{"clients": users, "network": "tcp,udp"}
		if ssHasServerKey {
			settings["method"], settings["password"] = ssMethod, ssServerPassword
		}
		inbound["settings"] = settings
	case "reality":
		inbound["protocol"] = "vless"
		inbound["settings"] = object{"clients": users, "decryption": "none"}
		stream = object{"network": "raw", "security": "reality", "realitySettings": object{"target": o.RealityTarget, "serverNames": []string{o.SNI}, "privateKey": base64.RawURLEncoding.EncodeToString(mustDecode(serverPrivate)), "shortIds": []string{sid}}}
	case "xhttp":
		inbound["protocol"] = "vless"
		inbound["settings"] = object{"clients": users, "decryption": "none"}
		stream = object{"network": "xhttp", "security": "tls", "xhttpSettings": object{"path": path, "mode": "auto"}}
	case "hysteria2":
		inbound["protocol"] = "hysteria"
		inbound["settings"] = object{"version": 2, "users": users}
		stream = object{"network": "hysteria", "security": "tls", "hysteriaSettings": object{"version": 2}}
		if obfsPassword != "" {
			stream["finalmask"] = object{"udp": []object{{"type": "salamander", "settings": object{"password": obfsPassword}}}}
		}
	case "wireguard":
		inbound["protocol"] = "wireguard"
		inbound["settings"] = object{"secretKey": serverPrivate, "address": []string{"10.77.0.1/32"}, "peers": peers, "noKernelTun": true, "mtu": 1280}
		extension = "conf"
	}
	if o.Protocol == "xhttp" || o.Protocol == "hysteria2" || o.Protocol == "trojan" {
		alpn := []string{"h2", "http/1.1"}
		if o.Protocol == "hysteria2" {
			alpn = []string{"h3"}
		} else if o.Protocol == "trojan" {
			alpn = []string{"http/1.1"}
		}
		stream["tlsSettings"] = object{"alpn": alpn, "certificates": []object{{"certificateFile": o.Cert, "keyFile": o.Key}}}
	}
	if len(stream) > 0 {
		inbound["streamSettings"] = stream
	}
	root := object{"log": object{"loglevel": "warning"}, "inbounds": []object{inbound}, "outbounds": []object{{"protocol": "freedom"}}}
	if (st.APIPort > 0 || st.APISocket != "") && Metered(o.Protocol) {
		// Loopback-only statistics API (the classic form: a dokodemo-door
		// inbound routed to the api handler), plus per-user counters.
		root["inbounds"] = []object{inbound, {
			"tag": "api", "listen": "127.0.0.1", "port": st.APIPort,
			"protocol": "dokodemo-door", "settings": object{"address": "127.0.0.1"},
		}}
		root["stats"] = object{}
		root["api"] = object{"tag": "api", "services": []string{"StatsService"}}
		root["policy"] = object{"levels": object{"0": object{"statsUserUplink": true, "statsUserDownlink": true}}}
		root["routing"] = object{"rules": []object{{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"}}}
		if st.APISocket != "" {
			root["inbounds"] = []object{inbound}
			root["api"] = object{"tag": "api", "listen": st.APISocket, "services": []string{"StatsService", "HandlerService"}}
			delete(root, "routing")
		}
	}
	if o.QuotaBridge != nil {
		if api, ok := root["api"].(object); ok {
			api["services"] = []string{"StatsService", "HandlerService"}
		}
	}
	if err := applyQuotaBridge(root, o); err != nil {
		return Bundle{}, err
	}
	server, err := json.MarshalIndent(root, "", "  ")
	return Bundle{Server: server, Clients: profiles, Extension: extension}, err
}
func mustDecode(s string) []byte { b, _ := base64.StdEncoding.DecodeString(s); return b }


// TrustTLSPath admits exact administrator-selected file paths to Mihomo's
// SAFE_PATHS. No whitespace, environment expansion, list separators or traversal.
func TrustTLSPath(p string) bool{
 return filepath.IsAbs(p) && p!="/" && filepath.Clean(p)==p && regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`).MatchString(p) 
}
