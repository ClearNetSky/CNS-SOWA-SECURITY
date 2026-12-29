package api

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/miekg/dns"
)

func (s *Server) dnsView() map[string]interface{} {
	warnings := s.dns.Warnings()
	if warnings == nil {
		warnings = []string{}
	}
	return map[string]interface{}{
		"settings":  s.cfg.Snapshot().DNS,
		"running":   s.dns.IsRunning(),
		"error":     s.dns.LastError(),
		"warnings":  warnings,
		"cache":     s.dns.CacheStats(),
		"upstreams": s.dns.UpstreamStatus(),
	}
}

func (s *Server) dnsGet(w http.ResponseWriter, r *http.Request) { ok(w, s.dnsView()) }

// cleanList trims entries and drops empty lines, comments and duplicates
func cleanList(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || strings.HasPrefix(v, "#") || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func (s *Server) dnsPut(w http.ResponseWriter, r *http.Request) {
	// Two snapshots: decoding reuses the backing arrays of slices
	old, next := s.cfg.Snapshot().DNS, s.cfg.Snapshot().DNS
	if err := decode(r, &next); err != nil {
		fail(w, err)
		return
	}
	next.BindHost = strings.TrimSpace(next.BindHost)
	next.Upstreams = cleanList(next.Upstreams)
	next.FallbackServers = cleanList(next.FallbackServers)
	next.BootstrapDNS = cleanList(next.BootstrapDNS)
	if err := next.Validate(); err != nil {
		fail(w, err)
		return
	}
	web := s.cfg.Snapshot().Web
	if (next.DOHEnabled && next.DOHPort == web.Port) || (next.DOTEnabled && next.DOTPort == web.Port) {
		fail(w, &config.ValidationError{Field: "doh_port", Message: "this port is used by the web interface"})
		return
	}
	set := func(d config.DNSConfig) error {
		return s.cfg.UpdateE(func(c *config.Config) error { c.DNS = d; return nil })
	}
	if err := set(next); err != nil {
		fail(w, err)
		return
	}
	if err := s.applyDNS(); err != nil {
		// The new address cannot be used: undo everything, so that the saved
		// settings always match what is running
		if uerr := set(old); uerr == nil {
			_ = s.applyDNS()
		}
		fail(w, &config.ValidationError{Field: "port", Message: err.Error()})
		return
	}
	ok(w, s.dnsView())
}

func (s *Server) dnsTestUpstreams(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Upstreams []string `json:"upstreams"`
		Bootstrap []string `json:"bootstrap"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	list := cleanList(req.Upstreams)
	if len(list) == 0 {
		fail(w, badRequest("enter at least one upstream server"))
		return
	}
	if len(list) > 50 {
		fail(w, badRequest("too many servers (50 at most)"))
		return
	}
	bootstrap := cleanList(req.Bootstrap)
	if len(bootstrap) == 0 {
		bootstrap = s.cfg.Snapshot().DNS.BootstrapDNS
	}
	ok(w, s.dns.TestUpstreams(r.Context(), list, bootstrap))
}

func (s *Server) dnsLookup(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	qtype := dns.TypeA
	if t := strings.ToUpper(strings.TrimSpace(q.Get("type"))); t != "" {
		v, found := dns.StringToType[t]
		if !found {
			fail(w, badRequest("unknown record type: "+t))
			return
		}
		qtype = v
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res, err := s.dns.Lookup(ctx, q.Get("name"), qtype, strings.TrimSpace(q.Get("client")))
	if err != nil {
		fail(w, badRequest(err.Error()))
		return
	}
	ok(w, res)
}

func (s *Server) dnsCacheClear(w http.ResponseWriter, r *http.Request) {
	s.dns.ClearCache()
	ok(w, map[string]bool{"ok": true})
}

// ---------------------------------------------------------------------
// Access control
// ---------------------------------------------------------------------

func (s *Server) accessGet(w http.ResponseWriter, r *http.Request) {
	ok(w, s.cfg.Snapshot().Access)
}

func (s *Server) accessPut(w http.ResponseWriter, r *http.Request) {
	next := s.cfg.Snapshot().Access
	if err := decode(r, &next); err != nil {
		fail(w, err)
		return
	}
	next.AllowedClients = cleanList(next.AllowedClients)
	next.DisallowedClients = cleanList(next.DisallowedClients)
	next.BlockedHosts = cleanList(next.BlockedHosts)
	check := func(field string, list []string) error {
		for _, v := range list {
			if _, err := net.ParseMAC(v); err == nil {
				return &config.ValidationError{Field: field, Message: v + ": MAC addresses are not supported here, use an IP address, a network or a ClientID"}
			}
			if !config.IsValidClientMatcher(strings.ToLower(v)) {
				return &config.ValidationError{Field: field, Message: "invalid client: " + v}
			}
		}
		return nil
	}
	if err := check("allowed_clients", next.AllowedClients); err != nil {
		fail(w, err)
		return
	}
	if err := check("disallowed_clients", next.DisallowedClients); err != nil {
		fail(w, err)
		return
	}
	for i, h := range next.BlockedHosts {
		name := config.CleanDomain(h)
		if !config.IsValidDomainPattern(name) {
			fail(w, &config.ValidationError{Field: "blocked_hosts", Message: "invalid domain: " + h})
			return
		}
		next.BlockedHosts[i] = name
	}
	if err := s.update(func(c *config.Config) error { c.Access = next; return nil }); err != nil {
		fail(w, err)
		return
	}
	ok(w, next)
}

// ---------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------

type certRequest struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// tlsCheck describes a certificate so that mistakes are found before saving
func (s *Server) tlsCheck(w http.ResponseWriter, r *http.Request) {
	var req certRequest
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	info, err := netutil.InspectKeyPair(strings.TrimSpace(req.Cert), strings.TrimSpace(req.Key))
	if err != nil {
		fail(w, badRequest(err.Error()))
		return
	}
	ok(w, info)
}

// tlsSelfSigned creates a certificate for the addresses of this computer
func (s *Server) tlsSelfSigned(w http.ResponseWriter, r *http.Request) {
	names := []string{"localhost", "sowa.lan"}
	if h := hostname(); h != "" && config.IsValidHostname(h) {
		names = append(names, strings.ToLower(h))
	}
	ips := append([]net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}, netutil.LocalIPs()...)
	cert, key, err := netutil.GenerateSelfSigned(filepath.Join(config.GetConfigDir(), "tls"), names, ips)
	if err != nil {
		fail(w, err)
		return
	}
	info, err := netutil.InspectKeyPair(cert, key)
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]interface{}{"cert": cert, "key": key, "info": info})
}
