package protocols

import "testing"

func TestFourAccountModes(t *testing.T) {
	seen := map[string]bool{}
	finite := map[string]bool{"managed-tlsvision": true, "reality": true, "reality2": true, "managed-xhttp-reality": true, "xhttp": true, "vless": true}
	excluded := map[string]bool{"soar-direct": true, "managed-trusttunnel": true, "managed-trusttunnel-quic": true, "managed-openvpn-tcp": true}
	for _, r := range Inventory() {
		if seen[r.ID] || !r.Unlimited || r.Timed == excluded[r.ID] || r.Quota != finite[r.ID] || r.Both != finite[r.ID] {
			t.Fatalf("unexpected route policy: %+v", r)
		}
		seen[r.ID] = true
	}
	if len(seen) != 31 {
		t.Fatal("inventory drift")
	}
	for path := Ordinary; path <= PrivateLeaf; path++ {
		if Allows("unknown", path, false, false, true) || Allows("unknown", path, true, true, true) {
			t.Fatal("unknown protocol allowed")
		}
	}
}
