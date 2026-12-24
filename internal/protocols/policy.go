// Package protocols defines the account capabilities shared by provisioning
// and every export surface. Counting traffic and enforcing a quota are
// separate capabilities.
package protocols

func IsShadowsocks(protocol string) bool {
	return protocol == "ss2022" || protocol == "ss2022-aes128" || protocol == "ss-aead-chacha20"
}

func Metered(protocol string) bool {
	if IsShadowsocks(protocol) {
		return true
	}
	switch protocol {
	case "vless", "reality", "xhttp", "trojan", "vlessenc":
		return true
	}
	return false
}

// QuotaEligible preserves the existing quota paths. The pinned Xray counts
// the new protocols, but HandlerService removal leaves established streams
// alive. They must not provide a bypass for a traffic-limited account.
func QuotaEligible(protocol string) bool {
	switch protocol {
	case "vless", "reality", "xhttp":
		return true
	}
	return false
}

func IsTrustTunnel(protocol string) bool {
 return protocol == "trusttunnel" || protocol == "trusttunnel-quic"
}

func Allowed(protocol string, trafficLimited, expires bool) bool {
	// No reviewed panel OpenVPN server lifecycle or strict per-account
	// metering adapter is implemented. Do not let a future raw protocol
	// label enter provisioning/export before these capabilities are proved.
	switch protocol {
	case "openvpn", "openvpn-tcp", "openvpn-udp":
		return false
	}
 if IsTrustTunnel(protocol) && (trafficLimited || expires) {
  return false
 }
	if trafficLimited && !QuotaEligible(protocol) {
		return false
	}
	// Direct Soar has a shared server key and no per-account authentication.
	// Its access cannot be revoked when a timed account expires.
	return protocol != "soar-direct" || !expires
}
