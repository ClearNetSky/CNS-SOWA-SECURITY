package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// ValidationError is returned for invalid user input. Field names the
// offending setting so the UI can highlight it.
type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (e *ValidationError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return e.Field + ": " + e.Message
}

func invalid(field, format string, args ...interface{}) error {
	return &ValidationError{Field: field, Message: fmt.Sprintf(format, args...)}
}

// UpstreamKind identifies the protocol of an upstream address
type UpstreamKind string

// Supported upstream protocols
const (
	UpstreamUDP   UpstreamKind = "udp"
	UpstreamTCP   UpstreamKind = "tcp"
	UpstreamDoT   UpstreamKind = "tls"
	UpstreamDoH   UpstreamKind = "https"
	UpstreamCrypt UpstreamKind = "sdns"
)

// ParsedUpstream is a validated upstream address
type ParsedUpstream struct {
	Kind UpstreamKind
	Host string // host name or IP (no brackets)
	Port string
	URL  string // full URL for DoH
}

// Address returns host:port
func (p ParsedUpstream) Address() string {
	return net.JoinHostPort(p.Host, p.Port)
}

// ParseUpstream validates and parses an upstream server address. Supported:
//
//	1.1.1.1, 1.1.1.1:53, [2606:4700::1111]:53, udp://…, tcp://…,
//	tls://host[:853], https://host[:port]/path
func ParseUpstream(raw string) (ParsedUpstream, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedUpstream{}, fmt.Errorf("empty upstream address")
	}
	lower := strings.ToLower(s)

	switch {
	case strings.HasPrefix(lower, "https://"):
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return ParsedUpstream{}, fmt.Errorf("invalid DNS-over-HTTPS URL %q", s)
		}
		port := u.Port()
		if port == "" {
			port = "443"
		} else if p, err := strconv.Atoi(port); err != nil || !validPort(p) {
			return ParsedUpstream{}, fmt.Errorf("invalid DNS-over-HTTPS URL %q", s)
		}
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		return ParsedUpstream{Kind: UpstreamDoH, Host: u.Hostname(), Port: port, URL: u.String()}, nil

	case strings.HasPrefix(lower, "tls://"):
		host, port, err := splitHostPortDefault(s[len("tls://"):], "853")
		if err != nil {
			return ParsedUpstream{}, fmt.Errorf("invalid DNS-over-TLS address %q: %v", s, err)
		}
		return ParsedUpstream{Kind: UpstreamDoT, Host: host, Port: port}, nil

	case strings.HasPrefix(lower, "tcp://"):
		host, port, err := splitHostPortDefault(s[len("tcp://"):], "53")
		if err != nil {
			return ParsedUpstream{}, fmt.Errorf("invalid TCP address %q: %v", s, err)
		}
		if net.ParseIP(host) == nil {
			return ParsedUpstream{}, fmt.Errorf("plain DNS upstream %q must be an IP address", s)
		}
		return ParsedUpstream{Kind: UpstreamTCP, Host: host, Port: port}, nil

	case strings.HasPrefix(lower, "sdns://"):
		return ParsedUpstream{}, fmt.Errorf("DNSCrypt (sdns://) upstreams are not supported yet; use https:// or tls://")

	case strings.HasPrefix(lower, "quic://"), strings.HasPrefix(lower, "h3://"):
		return ParsedUpstream{}, fmt.Errorf("DNS-over-QUIC/HTTP3 upstreams are not supported; use https:// or tls://")

	case strings.Contains(lower, "://") && !strings.HasPrefix(lower, "udp://"):
		return ParsedUpstream{}, fmt.Errorf("unsupported upstream scheme in %q", s)
	}

	if strings.HasPrefix(lower, "udp://") {
		s = s[len("udp://"):]
	}
	host, port, err := splitHostPortDefault(s, "53")
	if err != nil {
		return ParsedUpstream{}, fmt.Errorf("invalid DNS server %q: %v", raw, err)
	}
	if net.ParseIP(host) == nil {
		return ParsedUpstream{}, fmt.Errorf("plain DNS upstream %q must be an IP address", raw)
	}
	return ParsedUpstream{Kind: UpstreamUDP, Host: host, Port: port}, nil
}

// splitHostPortDefault splits host[:port], accepting bare IPv6 addresses
func splitHostPortDefault(s, defPort string) (string, string, error) {
	s = strings.TrimSpace(strings.TrimSuffix(s, "/"))
	if s == "" {
		return "", "", fmt.Errorf("missing host")
	}
	// Bare IPv6 without brackets/port
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), defPort, nil
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		ip := net.ParseIP(s[1 : len(s)-1])
		if ip == nil {
			return "", "", fmt.Errorf("invalid IPv6 address")
		}
		return ip.String(), defPort, nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		// No port
		if !strings.Contains(s, ":") {
			if !IsValidHostname(s) {
				return "", "", fmt.Errorf("invalid host name")
			}
			return s, defPort, nil
		}
		return "", "", err
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", "", fmt.Errorf("invalid port %q", port)
	}
	if net.ParseIP(host) == nil && !IsValidHostname(host) {
		return "", "", fmt.Errorf("invalid host name")
	}
	return host, port, nil
}

// ASCIIDomain converts an international domain name ("пример.рф",
// "*.пример.рф") to the form used in DNS. ok is false when the name cannot be
// written that way.
func ASCIIDomain(s string) (name string, ok bool) {
	if isASCII(s) {
		return s, true
	}
	labels := strings.Split(s, ".")
	for i, label := range labels {
		if isASCII(label) {
			continue
		}
		a, err := idna.Lookup.ToASCII(label)
		if err != nil {
			return s, false
		}
		labels[i] = a
	}
	return strings.Join(labels, "."), true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// CleanDomain brings a domain name typed by a person to the form used in DNS.
// What it cannot convert stays as it is and is refused by IsValidHostname.
func CleanDomain(s string) string {
	s, _ = ASCIIDomain(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")))
	return s
}

// IsValidHostname reports whether s is a syntactically valid DNS name
func IsValidHostname(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

// IsValidDomainPattern accepts a host name optionally prefixed by "*."
func IsValidDomainPattern(s string) bool {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "*.")
	return IsValidHostname(s)
}

// IsValidClientMatcher accepts an IP, a CIDR, a MAC or a ClientID
func IsValidClientMatcher(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return true
	}
	if _, err := net.ParseMAC(s); err == nil {
		return true
	}
	return IsValidClientID(s)
}

// IsValidClientID accepts identifiers used in DoH paths: [a-z0-9-], 1..64
func IsValidClientID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// IsValidIPOrCIDR accepts an IP address or a CIDR block
func IsValidIPOrCIDR(s string) bool {
	s = strings.TrimSpace(s)
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

// ParseHHMM parses "HH:MM" into minutes since midnight, or -1
func ParseHHMM(s string) int {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return -1
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 24 || m < 0 || m > 59 || (h == 24 && m != 0) {
		return -1
	}
	return h*60 + m
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

// Validate checks the DNS section
func (d *DNSConfig) Validate() error {
	if d.BindHost != "" && net.ParseIP(d.BindHost) == nil {
		return invalid("bind_host", "listen address must be an IP address (e.g. 0.0.0.0)")
	}
	if !validPort(d.Port) {
		return invalid("port", "port must be between 1 and 65535")
	}
	if len(d.Upstreams) == 0 && len(d.FallbackServers) == 0 {
		return invalid("upstreams", "at least one upstream DNS server is required")
	}
	for _, u := range d.Upstreams {
		if _, err := ParseUpstream(u); err != nil {
			return invalid("upstreams", "%v", err)
		}
	}
	for _, u := range d.FallbackServers {
		if _, err := ParseUpstream(u); err != nil {
			return invalid("fallback_servers", "%v", err)
		}
	}
	for _, b := range d.BootstrapDNS {
		p, err := ParseUpstream(b)
		if err != nil || (p.Kind != UpstreamUDP && p.Kind != UpstreamTCP) {
			return invalid("bootstrap_dns", "bootstrap DNS %q must be a plain IP address", b)
		}
	}
	for i := range d.DomainServers {
		if err := d.DomainServers[i].validate(); err != nil {
			return err
		}
	}
	if d.LocalRouter = strings.TrimSpace(d.LocalRouter); d.LocalRouter != "" && net.ParseIP(d.LocalRouter) == nil {
		return invalid("local_router", "enter the IP address of the router")
	}
	switch d.UpstreamMode {
	case "", UpstreamLoadBalance, UpstreamParallel, UpstreamSequential:
	default:
		return invalid("upstream_mode", "unknown upstream mode %q", d.UpstreamMode)
	}
	if d.UpstreamTimeout < 0 || d.UpstreamTimeout > 60 {
		return invalid("upstream_timeout", "timeout must be between 1 and 60 seconds")
	}
	if d.CacheSize < 1 || d.CacheSize > 5_000_000 {
		return invalid("cache_size", "cache size must be between 1 and 5,000,000 entries")
	}
	if d.CacheTTLMin < 0 || d.CacheTTLMax < 0 || (d.CacheTTLMax > 0 && d.CacheTTLMin > d.CacheTTLMax) {
		return invalid("cache_ttl_min", "minimum TTL must not exceed maximum TTL")
	}
	if d.RateLimit < 0 || d.RateLimit > 100000 {
		return invalid("rate_limit", "rate limit must be between 0 and 100000")
	}
	switch d.BlockingMode {
	case "", BlockingDefault, BlockingNXDomain, BlockingRefused:
	case BlockingCustomIP:
		d.BlockingIPv4, d.BlockingIPv6 = strings.TrimSpace(d.BlockingIPv4), strings.TrimSpace(d.BlockingIPv6)
		ip4, ip6 := net.ParseIP(d.BlockingIPv4), net.ParseIP(d.BlockingIPv6)
		if d.BlockingIPv4 != "" && (ip4 == nil || ip4.To4() == nil) {
			return invalid("blocking_ipv4", "invalid IPv4 address")
		}
		if d.BlockingIPv6 != "" && (ip6 == nil || ip6.To4() != nil) {
			return invalid("blocking_ipv6", "invalid IPv6 address")
		}
		if d.BlockingIPv4 == "" && d.BlockingIPv6 == "" {
			return invalid("blocking_ipv4", "custom IP blocking mode needs at least one address")
		}
	default:
		return invalid("blocking_mode", "unknown blocking mode %q", d.BlockingMode)
	}
	if d.BlockedResponseTTL < 0 || d.BlockedResponseTTL > 86400 {
		return invalid("blocked_response_ttl", "TTL must be between 0 and 86400")
	}
	if d.DOHEnabled {
		if !validPort(d.DOHPort) {
			return invalid("doh_port", "invalid DoH port")
		}
		if d.DOHCert == "" || d.DOHKey == "" {
			return invalid("doh_cert", "DNS-over-HTTPS needs a certificate and a private key")
		}
	}
	if d.DOTEnabled {
		if !validPort(d.DOTPort) {
			return invalid("dot_port", "invalid DoT port")
		}
		if d.DOTCert == "" || d.DOTKey == "" {
			return invalid("dot_cert", "DNS-over-TLS needs a certificate and a private key")
		}
	}
	if d.DOHEnabled && d.DOTEnabled && d.DOHPort == d.DOTPort {
		return invalid("dot_port", "DoH and DoT cannot use the same port")
	}
	return nil
}

func (d *DomainServer) validate() error {
	domains, upstreams := []string{}, []string{}
	for _, v := range d.Domains {
		v = strings.TrimPrefix(strings.TrimPrefix(CleanDomain(v), "*."), ".")
		if v == "" {
			continue
		}
		if !IsValidHostname(v) {
			return invalid("domain_servers", "invalid domain: %s", v)
		}
		domains = append(domains, v)
	}
	for _, v := range d.Upstreams {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if _, err := ParseUpstream(v); err != nil {
			return invalid("domain_servers", "%v", err)
		}
		upstreams = append(upstreams, v)
	}
	if len(domains) == 0 || len(upstreams) == 0 {
		return invalid("domain_servers", "enter at least one domain and one server")
	}
	d.Domains, d.Upstreams = domains, upstreams
	return nil
}

// Validate checks the DHCP section (only strictly when enabled)
func (d *DHCPConfig) Validate() error {
	for _, l := range d.StaticLeases {
		if _, err := net.ParseMAC(l.MAC); err != nil {
			return invalid("static_leases", "invalid MAC address %q", l.MAC)
		}
		if ip := net.ParseIP(l.IP); ip == nil || ip.To4() == nil {
			return invalid("static_leases", "invalid IPv4 address %q", l.IP)
		}
	}
	if d.LeaseDuration != 0 && (d.LeaseDuration < 60 || d.LeaseDuration > 365*86400) {
		return invalid("lease_duration", "lease duration must be between 60 seconds and 365 days")
	}
	if !d.Enabled {
		return nil
	}
	ip4 := func(field, v string) (net.IP, error) {
		ip := net.ParseIP(strings.TrimSpace(v))
		if ip == nil || ip.To4() == nil {
			return nil, invalid(field, "a valid IPv4 address is required")
		}
		return ip.To4(), nil
	}
	gw, err := ip4("gateway_ip", d.GatewayIP)
	if err != nil {
		return err
	}
	mask, err := ip4("subnet_mask", d.SubnetMask)
	if err != nil {
		return err
	}
	if ones, bits := net.IPMask(mask).Size(); bits == 0 || ones < 8 || ones > 30 {
		return invalid("subnet_mask", "invalid subnet mask")
	}
	start, err := ip4("range_start", d.RangeStart)
	if err != nil {
		return err
	}
	end, err := ip4("range_end", d.RangeEnd)
	if err != nil {
		return err
	}
	network := &net.IPNet{IP: gw.Mask(net.IPMask(mask)), Mask: net.IPMask(mask)}
	if !network.Contains(start) || !network.Contains(end) {
		return invalid("range_start", "the address range must be inside the gateway's subnet %s", network)
	}
	if ipToU32(start) > ipToU32(end) {
		return invalid("range_end", "range end must not be lower than range start")
	}
	if ipToU32(end)-ipToU32(start) > 65535 {
		return invalid("range_end", "the address range is too large")
	}
	return nil
}

func ipToU32(ip net.IP) uint32 {
	ip = ip.To4()
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

// Validate checks a DNS rewrite
func (r *DNSRewrite) Validate() error {
	r.Domain = CleanDomain(r.Domain)
	r.Answer = strings.TrimSpace(r.Answer)
	if !IsValidDomainPattern(r.Domain) {
		return invalid("domain", "invalid domain %q (use example.com or *.example.com)", r.Domain)
	}
	if net.ParseIP(r.Answer) != nil {
		return nil
	}
	ans := CleanDomain(r.Answer)
	if !IsValidHostname(ans) {
		return invalid("answer", "answer must be an IP address or a domain name")
	}
	if ans == r.Domain {
		return invalid("answer", "a domain cannot be rewritten to itself")
	}
	r.Answer = ans
	return nil
}

// Validate checks a client definition
func (c *ClientConfig) Validate() error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return invalid("name", "client name is required")
	}
	if len(c.IDs) == 0 {
		return invalid("ids", "at least one identifier (IP, CIDR, MAC or ClientID) is required")
	}
	for i, id := range c.IDs {
		id = strings.TrimSpace(id)
		if !IsValidClientMatcher(strings.ToLower(id)) {
			return invalid("ids", "invalid identifier %q", id)
		}
		c.IDs[i] = id
	}
	for _, u := range c.Upstreams {
		if _, err := ParseUpstream(u); err != nil {
			return invalid("upstreams", "%v", err)
		}
	}
	c.BlockedUntil = max(c.BlockedUntil, -1)
	return nil
}

// ValidateListSource checks a filter list source (URL or local file path)
func ValidateListSource(kind, source string) error {
	source = strings.TrimSpace(source)
	if source == "" {
		return invalid("url", "a URL or file path is required")
	}
	if kind == "file" {
		return nil
	}
	u, err := url.Parse(source)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return invalid("url", "enter a valid http(s) URL")
	}
	return nil
}
