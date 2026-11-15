package dnsrouter

import (
	"net"
	"sync"
	"time"
)

// Verification uses public identity material, not a client authentication
// secret. It gets a separate bounded budget and must never amplify UDP.
type verifyProtection struct {
	mu              sync.Mutex
	sources         map[string]verifySource
	pruned          time.Time
	requests, bytes tokenBudget
}
type verifySource struct {
	since, seen time.Time
	count       int
}

func (v *verifyProtection) allow(from net.Addr, now time.Time) bool {
	var ip net.IP
	switch a := from.(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *net.TCPAddr:
		ip = a.IP
	default:
		return false
	}
	if ip == nil {
		return false
	}
	key := ip.String()
	if ip.To4() == nil {
		key = ip.Mask(net.CIDRMask(64, 128)).String()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.sources == nil {
		v.sources = make(map[string]verifySource)
		v.requests.configure(512, 1024)
		v.bytes.configure(256<<10, 512<<10)
	}
	if !v.requests.allow(1) {
		return false
	}
	s, found := v.sources[key]
	if !found && len(v.sources) >= 4096 {
		if now.Sub(v.pruned) >= time.Second {
			for k, x := range v.sources {
				if now.Sub(x.seen) > time.Minute {
					delete(v.sources, k)
				}
			}
			v.pruned = now
		}
		if len(v.sources) >= 4096 {
			return false
		}
	}
	if now.Sub(s.since) >= time.Second || s.since.IsZero() {
		s.since = now
		s.count = 0
	}
	s.seen = now
	if s.count >= 64 {
		v.sources[key] = s
		return false
	}
	s.count++
	v.sources[key] = s
	return true
}
