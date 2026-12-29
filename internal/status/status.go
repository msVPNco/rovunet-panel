// Package status collects the small, read-only picture of a server that the
// interactive overview and the doctor both show: tunnels, services, users and
// certificates. It never changes anything.
package status

import (
	"path/filepath"
	"time"

	"github.com/msVPNco/rovunet-panel/internal/certs"
	"github.com/msVPNco/rovunet-panel/internal/config"
	"github.com/msVPNco/rovunet-panel/internal/service"
)

// TunnelState is one configured tunnel and whether its unit is running.
type TunnelState struct {
	Tag       string
	Transport string
	Backend   string
	// Managed is false for transports that use a system service instead of a
	// per-tunnel unit (SSH, SOCKS5).
	Managed bool
	Active  bool
}

// CertState is one certificate the server is expected to hold.
type CertState struct {
	Host     string
	DaysLeft int
	Missing  bool
}

// Snapshot is everything the overview needs in one read.
type Snapshot struct {
	Tunnels        []TunnelState
	ManagedTunnels int
	ActiveTunnels  int
	DNSTunnels     int
	Users          int
	ExpiredUsers   int
	Certs          []CertState
	RouterNeeded   bool
	RouterActive   bool
}

// Problems counts the conditions the overview should call out.
func (s Snapshot) Problems() int {
	n := 0
	for _, t := range s.Tunnels {
		if t.Managed && !t.Active {
			n++
		}
	}
	if s.RouterNeeded && !s.RouterActive {
		n++
	}
	for _, c := range s.Certs {
		if c.Missing || c.DaysLeft < 14 {
			n++
		}
	}
	n += s.ExpiredUsers
	return n
}

// Collect reads the current state. now is passed in so a caller (or a test)
// decides what "expired" means.
func Collect(cfg *config.Config, now time.Time) Snapshot {
	var snap Snapshot
	if cfg == nil {
		return snap
	}
	for _, t := range cfg.Tunnels {
		state := TunnelState{
			Tag:       t.Tag,
			Transport: t.Transport,
			Backend:   t.Backend,
			Managed:   !t.IsDirectTransport(),
		}
		if state.Managed {
			snap.ManagedTunnels++
			if active, _ := service.Status(service.TunnelServiceName(t.Tag)); active == "active" {
				state.Active = true
				snap.ActiveTunnels++
			}
		} else {
			// SSH and SOCKS5 use the system services; there is no unit of
			// ours to poll, so they are not counted against the server.
			state.Active = true
		}
		if t.IsDNSTunnel() {
			snap.DNSTunnels++
		}
		if c, ok := certState(t, now); ok {
			snap.Certs = append(snap.Certs, c)
		}
		snap.Tunnels = append(snap.Tunnels, state)
	}
	for _, u := range cfg.Users {
		snap.Users++
		if u.Expired(now) {
			snap.ExpiredUsers++
		}
	}
	snap.RouterNeeded = snap.DNSTunnels > 0
	if snap.RouterNeeded {
		if active, _ := service.Status("rovunet-dnsrouter"); active == "active" {
			snap.RouterActive = true
		}
	}
	return snap
}

// certState inspects the certificate a tunnel depends on. A NaiveProxy
// certificate is issued by Caddy in the background, so "missing" means it is
// still pending rather than broken.
func certState(t config.TunnelConfig, now time.Time) (CertState, bool) {
	var path, host string
	switch {
	case t.Naive != nil && t.Domain != "":
		host = t.Domain
		crt, _, ok := certs.FindCaddy(t.Domain)
		if !ok {
			return CertState{Host: host, Missing: true}, true
		}
		path = crt
	case t.Slipstream != nil:
		host = t.Domain
		path = filepath.Join(config.TunnelDir(t.Tag), "cert.pem")
	case t.StunTLS != nil && !t.StunTLS.Fronted():
		host = t.Domain
		path = t.StunTLS.Cert
		if path == "" {
			path = filepath.Join(config.TunnelDir(t.Tag), "cert.pem")
		}
	default:
		return CertState{}, false
	}
	info, err := certs.Inspect(path)
	if err != nil {
		return CertState{Host: host, Missing: true}, true
	}
	return CertState{Host: host, DaysLeft: int(info.NotAfter.Sub(now).Hours() / 24)}, true
}
