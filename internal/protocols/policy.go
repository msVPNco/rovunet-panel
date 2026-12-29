// Package protocols owns the admission capabilities of every route.
// Counting traffic, revoking credentials, and enforcing a shared limit
// are independent properties. Unknown routes are denied by default.
package protocols

type Path uint8

const (
	Ordinary Path = iota
	Native
	BoundBridge
	PrivateLeaf
)

type capabilities struct {
	timed, sampled, legacyQuota, native, bridge, private bool
}

var registry = map[string]capabilities{
	"vless":            {timed: true, sampled: true, legacyQuota: true, native: true},
	"reality":          {timed: true, sampled: true, legacyQuota: true, bridge: true},
	"xhttp":            {timed: true, sampled: true, legacyQuota: true, bridge: true},
	"tlsvision":        {timed: true, bridge: true},
	"xhttp-reality":    {timed: true, bridge: true},
	"ss2022":           {timed: true, sampled: true},
	"ss2022-aes128":    {timed: true, sampled: true},
	"ss-aead-chacha20": {timed: true, sampled: true},
	"trojan":           {timed: true, sampled: true},
	"vlessenc":         {timed: true, sampled: true},
	"hysteria2":        {timed: true},
	"wireguard":        {timed: true},
	"amneziawg":        {timed: true},
	"anytls":           {timed: true},
	"tuic":             {timed: true},
	"mieru-tcp":        {timed: true},
	"mieru-udp":        {timed: true},
	"dnstt":            {timed: true},
	"vaydns":           {timed: true},
	"soar":             {timed: true},
	"naive":            {timed: true},
	"stuntls":          {timed: true},
	"direct-ssh":       {timed: true},
	"direct-socks5":    {timed: true},
	"soar-direct":      {},
	"trusttunnel":      {},
	"trusttunnel-quic": {},
	"openvpn-tcp":      {private: true},
}

func IsShadowsocks(p string) bool {
	return p == "ss2022" || p == "ss2022-aes128" || p == "ss-aead-chacha20"
}
func IsTrustTunnel(p string) bool  { return p == "trusttunnel" || p == "trusttunnel-quic" }
func Metered(p string) bool        { return registry[p].sampled }
func QuotaEligible(p string) bool  { return registry[p].legacyQuota }
func BridgeProtocol(p string) bool { return registry[p].bridge }

// Allows decides capability only. The runtime must still verify the actual
// bridge binding, current balance and live session before granting traffic.
func Allows(p string, path Path, finite, timed, sqlite bool) bool {
	c, known := registry[p]
	if !known || path > PrivateLeaf || c.private != (path == PrivateLeaf) || timed && !c.timed {
		return false
	}
	if path == BoundBridge {
		return c.bridge && finite && sqlite
	}
	if !finite {
		return true
	}
	if sqlite {
		return path == Native && c.native
	}
	return c.legacyQuota
}
func Allowed(p string, finite, timed bool) bool { return Allows(p, Ordinary, finite, timed, false) }
