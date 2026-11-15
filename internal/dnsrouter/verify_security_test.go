package dnsrouter

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestPublicVerifyCannotAmplifyUDP(t *testing.T) {
	key := []byte("public-key-known-to-any-client")
	for _, size := range []uint16{200, 1232, 4096, 65535} {
		r := New(":0")
		r.AddVerifyRoute("t.example", key, 4096)
		var nonce [16]byte
		binary.BigEndian.PutUint16(nonce[14:], size)
		q := buildProbeQuery(t, key, []string{"t", "example"}, nonce, true, 65535)
		var answer []byte
		if !r.handleVerify(q, &net.UDPAddr{IP: net.ParseIP("192.0.2.1")}, func(p []byte) { answer = append([]byte(nil), p...) }) {
			t.Fatal("not recognized")
		}
		if len(answer) == 0 || len(answer) > len(q) || answer[2]&2 == 0 {
			t.Fatalf("unbounded/missing TC: query=%d answer=%d", len(q), len(answer))
		}
		// TCP fallback retains the same HMAC and response format.
		answer = nil
		r.handleVerify(q, &net.TCPAddr{IP: net.ParseIP("192.0.2.1")}, func(p []byte) { answer = append([]byte(nil), p...) })
		offset := len(q) - 11 + 12 + 1 // question, fixed RR header, TXT chunk prefix
		mac := hmac.New(sha256.New, key)
		mac.Write(nonce[:])
		mac.Write([]byte{1})
		if len(answer) < offset+32 || answer[2]&2 != 0 || !hmac.Equal(answer[offset:offset+32], mac.Sum(nil)) {
			t.Fatal("TCP verification lost")
		}
	}
}

func TestVerifyLimiterIsPerSourceAndIPv6Prefix(t *testing.T) {
	var v verifyProtection
	now := time.Now()
	a := &net.UDPAddr{IP: net.ParseIP("2001:db8::1")}
	for i := 0; i < 64; i++ {
		if !v.allow(a, now) {
			t.Fatal("premature limit")
		}
	}
	if v.allow(&net.UDPAddr{IP: net.ParseIP("2001:db8::2")}, now) {
		t.Fatal("IPv6 prefix bypass")
	}
	if !v.allow(&net.UDPAddr{IP: net.ParseIP("192.0.2.2")}, now) {
		t.Fatal("unrelated source denied")
	}
	if !v.allow(a, now.Add(time.Second)) {
		t.Fatal("limiter did not recover")
	}
}
