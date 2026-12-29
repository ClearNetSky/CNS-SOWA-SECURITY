package api

import (
	"net"
	"net/http"
	"strings"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/dhcp"
)

func (s *Server) dhcpView() map[string]interface{} {
	ifaces := dhcp.Interfaces()
	if ifaces == nil {
		ifaces = []dhcp.InterfaceInfo{}
	}
	return map[string]interface{}{
		"config":     s.cfg.Snapshot().DHCP,
		"status":     s.dhcp.Status(),
		"leases":     s.dhcp.Leases(),
		"interfaces": ifaces,
	}
}

func (s *Server) dhcpGet(w http.ResponseWriter, r *http.Request) {
	if s.dhcp == nil {
		fail(w, notFound("the DHCP server is not available"))
		return
	}
	ok(w, s.dhcpView())
}

// readDHCP returns the current settings and the ones in a request
func (s *Server) readDHCP(r *http.Request) (old, next config.DHCPConfig, err error) {
	if s.dhcp == nil {
		return old, next, notFound("the DHCP server is not available")
	}
	old, next = s.cfg.Snapshot().DHCP, s.cfg.Snapshot().DHCP
	next.StaticLeases = nil
	if err := decode(r, &next); err != nil {
		return old, next, err
	}
	next.StaticLeases = old.StaticLeases // managed by /api/dhcp/static
	for _, f := range []*string{&next.InterfaceName, &next.GatewayIP, &next.SubnetMask, &next.RangeStart, &next.RangeEnd} {
		*f = strings.TrimSpace(*f)
	}
	return old, next, nil
}

// dhcpCheck examines the network before the DHCP server is turned on
func (s *Server) dhcpCheck(w http.ResponseWriter, r *http.Request) {
	old, next, err := s.readDHCP(r)
	if err == nil && old.Enabled {
		err = conflict("the DHCP server is already turned on")
	}
	next.Enabled = true
	if err == nil {
		err = next.Validate()
	}
	if err != nil {
		fail(w, err)
		return
	}
	survey, err := dhcp.Explore(next)
	if err != nil {
		fail(w, badRequest("the DHCP server cannot be started: "+err.Error()))
		return
	}
	dns := s.cfg.Snapshot().DNS
	host := net.ParseIP(dns.BindHost)
	ok(w, struct {
		*dhcp.Survey
		DNS bool `json:"dns_ok"` // the devices will reach the DNS server
	}{survey, dns.Port == 53 && s.dns.IsRunning() && (host == nil || host.IsUnspecified() || dns.BindHost == survey.ServerIP)})
}

func (s *Server) dhcpPut(w http.ResponseWriter, r *http.Request) {
	old, next, err := s.readDHCP(r)
	if err == nil {
		err = next.Validate()
	}
	if err != nil {
		fail(w, err)
		return
	}
	set := func(d config.DHCPConfig) error {
		return s.cfg.UpdateE(func(c *config.Config) error { c.DHCP = d; return nil })
	}
	if err := set(next); err != nil {
		fail(w, err)
		return
	}
	if err := s.dhcp.ApplyConfig(); err != nil {
		// The network goes on with the settings that worked. New values are
		// kept for the next try, but without a server that cannot run.
		if old.Enabled {
			next = old
		}
		next.Enabled = old.Enabled
		if uerr := set(next); uerr == nil {
			_ = s.dhcp.ApplyConfig()
		}
		fail(w, badRequest("the DHCP server cannot be started: "+err.Error()))
		return
	}
	ok(w, s.dhcpView())
}

func (s *Server) dhcpStaticAdd(w http.ResponseWriter, r *http.Request) {
	var l config.StaticLease
	if err := decode(r, &l); err != nil {
		fail(w, err)
		return
	}
	mac, err := net.ParseMAC(strings.TrimSpace(l.MAC))
	if err != nil || len(mac) != 6 {
		fail(w, &config.ValidationError{Field: "mac", Message: "enter a MAC address like AA:BB:CC:DD:EE:FF"})
		return
	}
	ip := net.ParseIP(strings.TrimSpace(l.IP)).To4()
	if ip == nil {
		fail(w, &config.ValidationError{Field: "ip", Message: "enter an IPv4 address"})
		return
	}
	l.MAC, l.IP, l.Hostname = mac.String(), ip.String(), strings.TrimSpace(l.Hostname)
	if l.Hostname != "" && !config.IsValidHostname(l.Hostname) {
		fail(w, &config.ValidationError{Field: "hostname", Message: "the host name may contain letters, digits and hyphens"})
		return
	}
	err = s.update(func(c *config.Config) error {
		d := &c.DHCP
		if gw, mask := net.ParseIP(d.GatewayIP).To4(), net.ParseIP(d.SubnetMask).To4(); gw != nil && mask != nil {
			subnet := &net.IPNet{IP: gw.Mask(net.IPMask(mask)), Mask: net.IPMask(mask)}
			if !subnet.Contains(ip) {
				return &config.ValidationError{Field: "ip", Message: "the address is outside of the network " + subnet.String()}
			}
			if gw.Equal(ip) {
				return &config.ValidationError{Field: "ip", Message: "this is the address of the router"}
			}
		}
		leases := d.StaticLeases[:0:0]
		for _, e := range d.StaticLeases {
			em, _ := net.ParseMAC(e.MAC)
			if em.String() == l.MAC {
				continue // replaced
			}
			if e.IP == l.IP {
				return &config.ValidationError{Field: "ip", Message: l.IP + " is already reserved for " + e.MAC}
			}
			leases = append(leases, e)
		}
		d.StaticLeases = append(leases, l)
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, l)
}

func (s *Server) dhcpStaticDelete(w http.ResponseWriter, r *http.Request) {
	mac, err := net.ParseMAC(strings.TrimSpace(r.URL.Query().Get("mac")))
	if err != nil {
		fail(w, badRequest("invalid MAC address"))
		return
	}
	err = s.update(func(c *config.Config) error {
		for i, e := range c.DHCP.StaticLeases {
			if em, perr := net.ParseMAC(e.MAC); perr == nil && em.String() == mac.String() {
				c.DHCP.StaticLeases = append(c.DHCP.StaticLeases[:i], c.DHCP.StaticLeases[i+1:]...)
				return nil
			}
		}
		return notFound("reservation not found")
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]bool{"ok": true})
}
