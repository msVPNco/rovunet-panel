package protocols

import "testing"

func TestShadowsocksVariantsNeverBypassTrafficQuotas(t *testing.T) {
	for _, protocol := range []string{"ss2022", "ss2022-aes128", "ss-aead-chacha20"} {
		if !IsShadowsocks(protocol) || !Metered(protocol) || QuotaEligible(protocol) {
			t.Fatalf("incorrect accounting policy for %s", protocol)
		}
		for _, timed := range []bool{false, true} {
			if !Allowed(protocol, false, timed) || Allowed(protocol, true, timed) {
				t.Fatalf("incorrect eligibility for %s, timed=%v", protocol, timed)
			}
		}
	}
}

func TestUnreviewedOpenVPNNeverEntersAccountPolicy(t *testing.T) {
	for _, protocol := range []string{"openvpn", "openvpn-tcp", "openvpn-udp"} {
		if Metered(protocol) || QuotaEligible(protocol) {
			t.Fatalf("unreviewed OpenVPN claimed accounting capability: %s", protocol)
		}
		for _, limited := range []bool{false, true} {
			for _, timed := range []bool{false, true} {
				if Allowed(protocol, limited, timed) {
					t.Fatalf("unreviewed OpenVPN allowed: %s limited=%v timed=%v", protocol, limited, timed)
				}
			}
		}
	}
	// Keep the already reviewed finite VLESS path and other policies unchanged.
	if !Allowed("vless", true, true) || !Allowed("trojan", false, false) || Allowed("trojan", true, false) {
		t.Fatal("reviewed protocol policy changed")
	}
}
