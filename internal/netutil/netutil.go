// Package netutil contains small networking helpers shared by the DNS
// server, the filter-list downloader and the API.
package netutil

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultBootstrap is used when no bootstrap servers are configured
var DefaultBootstrap = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}

// HostPort adds defPort to an address without a port ("1.1.1.1" →
// "1.1.1.1:53", "2606:4700::1111" → "[2606:4700::1111]:53").
func HostPort(addr, defPort string) string {
	addr = strings.TrimSpace(addr)
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), defPort)
}

// BootstrapResolver returns a resolver that queries the given plain DNS
// servers directly instead of the operating system resolver, which may be
// pointing at this very server.
func BootstrapResolver(servers []string) *net.Resolver {
	addrs := bootstrapAddrs(servers)
	return newResolver(func() []string { return addrs })
}

// DynamicResolver is a BootstrapResolver that asks for the servers before
// every query, so configuration changes apply immediately
func DynamicResolver(servers func() []string) *net.Resolver {
	return newResolver(func() []string { return bootstrapAddrs(servers()) })
}

func bootstrapAddrs(servers []string) []string {
	var addrs []string
	for _, s := range servers {
		s = strings.TrimPrefix(strings.TrimSpace(s), "udp://")
		if s == "" {
			continue
		}
		host := s
		if h, _, err := net.SplitHostPort(s); err == nil {
			host = h
		}
		if net.ParseIP(strings.Trim(host, "[]")) == nil {
			continue // bootstrap servers must be IP addresses
		}
		addrs = append(addrs, HostPort(s, "53"))
	}
	if len(addrs) == 0 {
		for _, s := range DefaultBootstrap {
			addrs = append(addrs, HostPort(s, "53"))
		}
	}
	return addrs
}

func newResolver(servers func() []string) *net.Resolver {
	var next atomic.Uint32
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			addrs := servers()
			start := int(next.Add(1) % uint32(len(addrs)))
			var lastErr error
			for i := range addrs {
				conn, err := d.DialContext(ctx, network, addrs[(start+i)%len(addrs)])
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

// NewHTTPClient returns an HTTP client whose host names are resolved with
// the bootstrap resolver.
func NewHTTPClient(resolver *net.Resolver, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Resolver: resolver}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConns:          16,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
}

// ClientIP extracts the client IP from an address ("1.2.3.4:5678")
func ClientIP(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.IP
	case *net.TCPAddr:
		return a.IP
	}
	if addr == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	return net.ParseIP(host)
}

// NormalizeIP returns the canonical form of ip (IPv4-mapped IPv6 → IPv4)
func NormalizeIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

// AnonymizeIP zeroes the host part of an address: the last octet of IPv4
// and the last 80 bits of IPv6.
func AnonymizeIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		out := make(net.IP, 4)
		copy(out, v4)
		out[3] = 0
		return out
	}
	if len(ip) == net.IPv6len {
		out := make(net.IP, net.IPv6len)
		copy(out, ip[:6])
		return out
	}
	return ip
}

// IsLocal reports whether ip belongs to a private, loopback or link-local
// network
func IsLocal(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}
