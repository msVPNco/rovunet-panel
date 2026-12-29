package protocols

// Route describes the standard single-address installation. IDs may be
// customized locally. Authorization always uses the protocol and actual path.
type Route struct {
	ID       string
	Protocol string
}
type Eligibility struct {
	Route
	Unlimited, Timed, Quota, Both bool
}

// Inventory gives ceilings after provisioning. A bridge must actually be
// bound to the same ledger and OpenVPN must be privately enrolled.
func Inventory() []Eligibility {
	routes := []Route{
		{"managed-tlsvision", "tlsvision"}, {"reality", "reality"}, {"reality2", "reality"},
		{"managed-xhttp-reality", "xhttp-reality"}, {"xhttp", "xhttp"}, {"hysteria2", "hysteria2"},
		{"managed-mieru-tcp", "mieru-tcp"}, {"managed-mieru-udp", "mieru-udp"}, {"managed-anytls", "anytls"},
		{"managed-trusttunnel", "trusttunnel"}, {"managed-trusttunnel-quic", "trusttunnel-quic"},
		{"managed-ss-aead-chacha20", "ss-aead-chacha20"}, {"managed-ss2022", "ss2022"}, {"managed-ss2022-aes128", "ss2022-aes128"},
		{"managed-vlessenc", "vlessenc"}, {"managed-trojan", "trojan"}, {"managed-awg", "amneziawg"},
		{"naive-socks", "naive"}, {"naive-ssh", "naive"}, {"vless", "vless"}, {"stuntls", "stuntls"}, {"direct-ssh", "direct-ssh"},
		{"soar-direct", "soar-direct"}, {"soar-ssh", "soar"}, {"dnstt-socks", "dnstt"}, {"noizdns-socks", "dnstt"},
		{"dnstt-ssh", "dnstt"}, {"noizdns-ssh", "dnstt"}, {"vaydns-socks", "vaydns"}, {"vaydns-ssh", "vaydns"},
		{"managed-openvpn-tcp", "openvpn-tcp"},
	}
	var result []Eligibility
	for _, r := range routes {
		allowed := func(finite, timed bool) bool {
			path := Ordinary
			switch {
			case registry[r.Protocol].private:
				path = PrivateLeaf
			case registry[r.Protocol].native:
				path = Native
			case finite && BridgeProtocol(r.Protocol):
				path = BoundBridge
			}
			return Allows(r.Protocol, path, finite, timed, true)
		}
		result = append(result, Eligibility{r, allowed(false, false), allowed(false, true), allowed(true, false), allowed(true, true)})
	}
	return result
}
