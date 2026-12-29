// Package dhcp implements a small DHCPv4 server that hands out addresses
// and points clients to S.O.W.A Security as their DNS server.
package dhcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/crash"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
)

const (
	serverPort = 67
	clientPort = 68

	offerTime   = time.Minute      // an offered address is kept for the device
	declineTime = 30 * time.Minute // an address that somebody else uses is avoided
	keepTime    = 24 * time.Hour   // a device that was away gets its old address again
	checkEvery  = 10 * time.Second // is the network card still there?
)

// Lease is an address assignment
type Lease struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	Expires  int64  `json:"expires"` // unix seconds; 0 for static leases
	Static   bool   `json:"static"`
}

// Status describes the DHCP server
type Status struct {
	Enabled     bool   `json:"enabled"`
	Running     bool   `json:"running"`
	ServerIP    string `json:"server_ip,omitempty"`
	Interface   string `json:"interface,omitempty"`
	Error       string `json:"error,omitempty"`
	OtherServer string `json:"other_server,omitempty"` // devices also use this DHCP server
	Leases      int    `json:"leases"`                 // addresses of the pool in use
	PoolSize    int    `json:"pool_size"`
}

type offer struct {
	mac     string
	expires time.Time
}

// card is the network card that is served
type card struct {
	name string
	mac  string
	ip   string // address of this computer
}

// Server is the DHCP server
type Server struct {
	cfg       *config.Config
	leaseFile string

	ctl  sync.Mutex    // serializes starting and stopping
	stop chan struct{} // ends watch; guarded by ctl
	wg   sync.WaitGroup

	mu      sync.RWMutex // guards everything below
	conf    config.DHCPConfig
	conn    *net.UDPConn  // nil = not running
	served  chan struct{} // closed when the goroutine of conn has ended
	lastErr string
	own     card
	ownIP   net.IP
	subnet  *net.IPNet
	start   uint32
	end     uint32

	leases   map[string]*Lease // MAC → dynamic lease
	byIP     map[uint32]string // IP → MAC (dynamic)
	static   map[string]config.StaticLease
	staticI  map[uint32]string // IP → MAC (static)
	offers   map[uint32]offer
	offered  map[string]uint32    // MAC → offered IP
	declined map[uint32]time.Time // refused by a device: somebody else uses it
	dirty    bool                 // leases changed since they were saved

	other     net.IP // another DHCP server that devices use
	otherSeen time.Time
	fullSaid  time.Time // when the exhausted pool was reported

	macOf func(net.IP) string // neighbour table; replaced in tests
}

// New creates the DHCP server
func New(cfg *config.Config, dataDir string) *Server {
	s := &Server{
		cfg:       cfg,
		leaseFile: filepath.Join(dataDir, "dhcp_leases.json"),
		leases:    map[string]*Lease{},
		byIP:      map[uint32]string{},
		offers:    map[uint32]offer{},
		offered:   map[string]uint32{},
		declined:  map[uint32]time.Time{},
		macOf:     netutil.MACForIP,
	}
	s.loadLeases()
	s.setConf(cfg.Snapshot().DHCP)
	return s
}

func normMAC(mac string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil {
		return strings.ToLower(strings.TrimSpace(mac))
	}
	return hw.String()
}

// setConf takes over the settings and returns the previous ones
func (s *Server) setConf(c config.DHCPConfig) (prev config.DHCPConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, s.conf = s.conf, c
	s.static = map[string]config.StaticLease{}
	s.staticI = map[uint32]string{}
	for _, sl := range c.StaticLeases {
		mac := normMAC(sl.MAC)
		s.static[mac] = sl
		s.staticI[ipToU32(net.ParseIP(sl.IP))] = mac
	}
	return prev
}

// ---------------------------------------------------------------------
// Starting and stopping
// ---------------------------------------------------------------------

// Start starts serving when DHCP is enabled. When that is not possible the
// error is returned and it is tried again in the background: after a power
// failure the network is often ready later than this program.
func (s *Server) Start() error {
	s.ctl.Lock()
	if s.stop == nil {
		s.stop = make(chan struct{})
		s.wg.Add(1)
		go s.watch(s.stop)
	}
	s.ctl.Unlock()
	return s.ApplyConfig()
}

// Stop stops the server and saves the leases
func (s *Server) Stop() {
	s.ctl.Lock()
	if s.stop != nil {
		close(s.stop)
		s.stop = nil
	}
	s.close()
	s.ctl.Unlock()
	s.wg.Wait()
	s.saveLeases()
}

// ApplyConfig takes over the settings and restarts the server if necessary
func (s *Server) ApplyConfig() error {
	s.ctl.Lock()
	defer s.ctl.Unlock()
	next := s.cfg.Snapshot().DHCP
	prev := s.setConf(next)
	running := s.IsRunning()
	if running && next.Enabled && next.InterfaceName == prev.InterfaceName &&
		next.GatewayIP == prev.GatewayIP && next.SubnetMask == prev.SubnetMask &&
		next.RangeStart == prev.RangeStart && next.RangeEnd == prev.RangeEnd {
		return nil
	}
	s.close()
	if !next.Enabled {
		if running {
			log.Println("[DHCP] Turned off")
		}
		return nil
	}
	return s.open(next)
}

// open starts to serve; ctl must be held
func (s *Server) open(c config.DHCPConfig) error {
	conn, own, subnet, err := openCard(c)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.lastErr = err.Error()
		return err
	}
	s.lastErr = ""
	s.conn, s.served = conn, make(chan struct{})
	s.own, s.ownIP, s.subnet = own, net.ParseIP(own.ip).To4(), subnet
	s.start = ipToU32(net.ParseIP(c.RangeStart))
	s.end = ipToU32(net.ParseIP(c.RangeEnd))
	s.other = nil
	s.macOf(s.ownIP) // reads the neighbour table, so that it is there for the first device
	go s.serve(conn, s.served)
	log.Printf("[DHCP] Serving %s–%s on %s (%s)", c.RangeStart, c.RangeEnd, own.name, own.ip)
	return nil
}

func openCard(c config.DHCPConfig) (*net.UDPConn, card, *net.IPNet, error) {
	if err := c.Validate(); err != nil {
		return nil, card{}, nil, err
	}
	gw := net.ParseIP(c.GatewayIP).To4()
	mask := net.IPMask(net.ParseIP(c.SubnetMask).To4())
	subnet := &net.IPNet{IP: gw.Mask(mask), Mask: mask}
	own, err := findCard(netutil.ReadInterfaces(), subnet, c.InterfaceName)
	if err != nil {
		return nil, own, nil, err
	}
	conn, err := listen(net.ParseIP(own.ip).To4(), own.name, serverPort)
	if err != nil {
		return nil, own, nil, fmt.Errorf("cannot listen on UDP port %d: %w (is another DHCP server running on this computer?)", serverPort, netutil.ExplainBindError(err))
	}
	return conn, own, subnet, nil
}

// findCard finds the network card with an address of this computer in subnet
func findCard(list []netutil.Interface, subnet *net.IPNet, name string) (card, error) {
	for _, iface := range list {
		if !iface.Up || iface.Loopback || (name != "" && iface.Name != name) {
			continue
		}
		for _, a := range iface.Addrs {
			if a.IP.To4() != nil && subnet.Contains(a.IP) {
				return card{name: iface.Name, mac: iface.MAC, ip: a.IP.String()}, nil
			}
		}
	}
	if name != "" {
		return card{}, fmt.Errorf("the network card %q has no IPv4 address in %s; give this computer a fixed address in that network", name, subnet)
	}
	return card{}, fmt.Errorf("this computer has no IPv4 address in %s; give it a fixed address in that network", subnet)
}

// close stops serving; ctl must be held
func (s *Server) close() {
	s.mu.Lock()
	conn, served := s.conn, s.served
	s.conn, s.lastErr = nil, ""
	s.mu.Unlock()
	if conn != nil {
		conn.Close()
		<-served
	}
}

// watch keeps the server and its data in order
func (s *Server) watch(stop chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	for n := 1; ; n++ {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		s.check()
		if n%6 == 0 {
			s.tidy(time.Now())
			s.saveLeases()
		}
	}
}

// check starts the server again when the network card was not ready, was
// unplugged or has got another address
func (s *Server) check() {
	s.ctl.Lock()
	defer s.ctl.Unlock()
	s.mu.RLock()
	conf, own, subnet, running, lastErr := s.conf, s.own, s.subnet, s.conn != nil, s.lastErr
	s.mu.RUnlock()
	if s.stop == nil || !conf.Enabled {
		return
	}
	if running {
		if now, err := findCard(netutil.Interfaces(), subnet, conf.InterfaceName); err == nil && now == own {
			return
		}
		if now, err := findCard(netutil.ReadInterfaces(), subnet, conf.InterfaceName); err == nil && now == own {
			return // the first list was outdated
		}
		log.Printf("[DHCP] The network connection %s has changed", own.name)
		s.close()
	}
	if err := s.open(conf); err != nil && err.Error() != lastErr {
		log.Printf("[DHCP] Waiting for the network: %v", err)
	}
}

// tidy forgets what is no longer needed
func (s *Server) tidy(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for mac, l := range s.leases {
		if now.Unix() > l.Expires+int64(keepTime/time.Second) {
			s.dropLease(mac)
		}
	}
	for u, until := range s.declined {
		if now.After(until) {
			delete(s.declined, u)
		}
	}
	for _, o := range s.offers {
		if now.After(o.expires) {
			s.dropOffer(o.mac)
		}
	}
}

func (s *Server) serve(conn *net.UDPConn, served chan struct{}) {
	defer close(served)
	buf := make([]byte, 1500)
	var said time.Time
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			if time.Since(said) > time.Minute {
				said = time.Now()
				log.Printf("[DHCP] Read error: %v", err)
			}
			time.Sleep(time.Second)
			continue
		}
		// DHCP traffic is tiny: handle packets one by one (the buffer is reused)
		s.answer(conn, buf[:n])
	}
}

func (s *Server) answer(conn *net.UDPConn, request []byte) {
	defer func() {
		if rec := recover(); rec != nil {
			crash.Report("DHCP request", rec)
		}
	}()
	p, err := parsePacket(request)
	if err != nil || p.op != 1 {
		return
	}
	data, to, changed := s.handle(p)
	if data != nil {
		if _, err := conn.WriteToUDP(data, to); err != nil {
			log.Printf("[DHCP] Send failed: %v", err)
		}
	}
	if changed {
		// Known after a power failure too, otherwise another device
		// could get the same address
		s.saveLeases()
	}
}

// ---------------------------------------------------------------------
// Protocol
// ---------------------------------------------------------------------

// handle answers a request. data is nil when there is nothing to say;
// changed reports that an address has got another owner.
func (s *Server) handle(p *packet) (data []byte, to *net.UDPAddr, changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.giaddr.IsUnspecified() && !s.subnet.Contains(p.giaddr) {
		return nil, nil, false // forwarded from a network without addresses here
	}
	mac := p.chaddr.String()
	switch p.msgType() {
	case msgDiscover:
		ip := s.chooseIP(mac, p.ipOption(optRequestedIP))
		if ip == nil {
			if time.Since(s.fullSaid) > time.Minute {
				s.fullSaid = time.Now()
				log.Printf("[DHCP] All addresses are in use, %s gets none", mac)
			}
			return nil, nil, false
		}
		s.setOffer(mac, ipToU32(ip))
		return s.build(p, msgOffer, ip), destination(p, msgOffer), false
	case msgRequest:
		return s.handleRequest(p, mac)
	case msgRelease:
		if l := s.leases[mac]; l != nil && l.IP == p.ciaddr.String() {
			l.Expires = time.Now().Unix()
			s.dirty = true
		}
	case msgDecline:
		// The address is in use by someone else
		if ip := p.ipOption(optRequestedIP); ip != nil && s.subnet.Contains(ip) {
			s.dropLease(mac)
			s.dropOffer(mac)
			s.declined[ipToU32(ip)] = time.Now().Add(declineTime)
			log.Printf("[DHCP] %s refused %s: another device uses it", mac, ip)
			return nil, nil, true
		}
	case msgInform:
		return s.build(p, msgAck, nil), destination(p, msgAck), false
	}
	return nil, nil, false
}

func (s *Server) handleRequest(p *packet, mac string) (data []byte, to *net.UDPAddr, changed bool) {
	if id := p.ipOption(optServerID); id != nil && !id.Equal(s.ownIP) {
		// The device chose another DHCP server
		s.dropOffer(mac)
		s.other, s.otherSeen = id, time.Now()
		return nil, nil, false
	}
	want := p.ipOption(optRequestedIP)
	if want == nil && !p.ciaddr.IsUnspecified() {
		want = p.ciaddr // renewing
	}
	if want == nil || !s.acceptable(mac, want) {
		return s.build(p, msgNak, nil), destination(p, msgNak), false
	}
	if s.reserved(mac) != nil || mac == s.own.mac {
		s.dropLease(mac) // replaced by the reservation
	} else {
		u := ipToU32(want)
		name := sanitizeHostname(string(p.options[optHostname]))
		old := s.leases[mac]
		if old != nil && name == "" {
			name = old.Hostname
		}
		if old == nil || old.IP != want.String() || s.byIP[u] != mac {
			changed = true
			s.dropLease(s.byIP[u]) // expired
			s.dropLease(mac)
			log.Printf("[DHCP] %s → %s %s", want, mac, name)
		}
		s.leases[mac] = &Lease{MAC: mac, IP: want.String(), Hostname: name, Expires: time.Now().Add(s.leaseDuration()).Unix()}
		s.byIP[u] = mac
		s.dirty = true
	}
	s.dropOffer(mac)
	return s.build(p, msgAck, want), destination(p, msgAck), changed
}

func (s *Server) dropLease(mac string) {
	l := s.leases[mac]
	if l == nil {
		return
	}
	if u := ipToU32(net.ParseIP(l.IP)); s.byIP[u] == mac {
		delete(s.byIP, u)
	}
	delete(s.leases, mac)
	s.dirty = true
}

func (s *Server) setOffer(mac string, u uint32) {
	s.dropOffer(mac)
	s.dropOffer(s.offers[u].mac) // expired
	s.offers[u] = offer{mac: mac, expires: time.Now().Add(offerTime)}
	s.offered[mac] = u
}

func (s *Server) dropOffer(mac string) {
	if u, ok := s.offered[mac]; ok {
		delete(s.offers, u)
		delete(s.offered, mac)
	}
}

func (s *Server) leaseDuration() time.Duration {
	d := s.conf.LeaseDuration
	if d < 60 {
		d = 86400
	}
	return time.Duration(d) * time.Second
}

// reserved returns the address that is reserved for a device, nil if none.
// Reservations for another network do not count.
func (s *Server) reserved(mac string) net.IP {
	if ip := net.ParseIP(s.static[mac].IP); ip != nil && s.subnet.Contains(ip) {
		return ip.To4()
	}
	return nil
}

// available reports whether an address of the pool can be given to mac. The
// leases of other devices are up to the callers.
func (s *Server) available(u uint32, mac string) bool {
	host := u &^ ipToU32(net.IP(s.subnet.Mask))
	if u < s.start || u > s.end || host == 0 || u|ipToU32(net.IP(s.subnet.Mask)) == 1<<32-1 ||
		u == ipToU32(s.ownIP) || u == ipToU32(net.ParseIP(s.conf.GatewayIP)) {
		return false
	}
	if owner, ok := s.staticI[u]; ok && owner != mac {
		return false
	}
	now := time.Now()
	if o, ok := s.offers[u]; ok && o.mac != mac && now.Before(o.expires) {
		return false
	}
	return !now.Before(s.declined[u])
}

// acceptable reports whether mac may use ip
func (s *Server) acceptable(mac string, ip net.IP) bool {
	if mac == s.own.mac {
		return ip.Equal(s.ownIP)
	}
	if reserved := s.reserved(mac); reserved != nil {
		return ip.Equal(reserved)
	}
	u := ipToU32(ip)
	if !s.available(u, mac) {
		return false
	}
	l := s.leases[s.byIP[u]]
	return l == nil || l.MAC == mac || l.Expires <= time.Now().Unix()
}

// chooseIP picks an address for a device, nil when none is left
func (s *Server) chooseIP(mac string, requested net.IP) net.IP {
	if mac == s.own.mac {
		return s.ownIP // this computer must not get another one
	}
	if ip := s.reserved(mac); ip != nil {
		return ip
	}
	if l := s.leases[mac]; l != nil {
		if ip := net.ParseIP(l.IP).To4(); s.acceptable(mac, ip) {
			return ip
		}
	}
	if u, ok := s.offered[mac]; ok && s.acceptable(mac, u32ToIP(u)) {
		return u32ToIP(u)
	}
	if requested != nil && s.acceptable(mac, requested) {
		return requested.To4()
	}
	// The first free address, else the one that is expired for the longest
	// time, else one that a device without a lease seemed to use
	var expired, doubtful net.IP
	var since int64
	now := time.Now().Unix()
	for u := s.start; u <= s.end && u >= s.start; u++ {
		if !s.available(u, mac) {
			continue
		}
		ip := u32ToIP(u)
		if l := s.leases[s.byIP[u]]; l != nil {
			if l.Expires <= now && (expired == nil || l.Expires < since) {
				expired, since = ip, l.Expires
			}
			continue
		}
		if other := s.macOf(ip); other != "" && other != mac {
			doubtful = ip
			continue
		}
		return ip
	}
	if expired != nil {
		return expired
	}
	return doubtful
}

func (s *Server) build(p *packet, t byte, yiaddr net.IP) []byte {
	r := newReply(p, t, yiaddr, s.ownIP)
	if t == msgNak {
		return r.bytes()
	}
	if yiaddr != nil {
		lease := uint64(s.leaseDuration() / time.Second)
		r.addU32(optLeaseTime, uint32(lease))
		r.addU32(optRenewalTime, uint32(lease/2))
		r.addU32(optRebindingTime, uint32(lease*7/8))
	}
	r.add(optSubnetMask, s.subnet.Mask)
	if gw := net.ParseIP(s.conf.GatewayIP).To4(); gw != nil {
		r.add(optRouter, gw)
	}
	r.add(optDNS, s.ownIP) // this computer: S.O.W.A Security
	r.add(optDomainName, []byte("lan"))
	broadcast := make(net.IP, 4)
	for i := range broadcast {
		broadcast[i] = s.subnet.IP[i] | ^s.subnet.Mask[i]
	}
	r.add(optBroadcast, broadcast)
	return r.bytes()
}

// destination returns where a reply goes to (RFC 2131, section 4.1)
func destination(p *packet, t byte) *net.UDPAddr {
	switch {
	case !p.giaddr.IsUnspecified():
		return &net.UDPAddr{IP: p.giaddr, Port: serverPort} // through a relay
	case !p.ciaddr.IsUnspecified() && t != msgNak:
		return &net.UDPAddr{IP: p.ciaddr, Port: clientPort}
	}
	// The device has no address yet, or it must give up a wrong one
	return &net.UDPAddr{IP: net.IPv4bcast, Port: clientPort}
}

func sanitizeHostname(h string) string {
	h = strings.TrimSpace(strings.TrimRight(h, "\x00"))
	var b strings.Builder
	for _, r := range h {
		if b.Len() >= 63 {
			break
		}
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------
// Queries used by the rest of the application
// ---------------------------------------------------------------------

// Leases returns static and dynamic leases
func (s *Server) Leases() []Lease {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().Unix()
	out := make([]Lease, 0, len(s.leases)+len(s.static))
	for mac, sl := range s.static {
		out = append(out, Lease{MAC: mac, IP: sl.IP, Hostname: sl.Hostname, Static: true})
	}
	for mac, l := range s.leases {
		// A new reservation counts from the next request of the device on
		if _, static := s.static[mac]; !static && l.Expires >= now {
			out = append(out, *l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return ipToU32(net.ParseIP(out[i].IP)) < ipToU32(net.ParseIP(out[j].IP)) })
	return out
}

// Status returns the server state
func (s *Server) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := Status{Enabled: s.conf.Enabled, Running: s.conn != nil, Error: s.lastErr}
	if !st.Running {
		return st
	}
	st.ServerIP, st.Interface = s.own.ip, s.own.name
	st.PoolSize = int(s.end - s.start + 1)
	if s.other != nil && time.Since(s.otherSeen) < time.Hour {
		st.OtherServer = s.other.String()
	}
	used := map[uint32]bool{}
	for u := range s.staticI {
		used[u] = true
	}
	now := time.Now().Unix()
	for u, mac := range s.byIP {
		if l := s.leases[mac]; l != nil && l.Expires >= now {
			used[u] = true
		}
	}
	for u := range used {
		if u >= s.start && u <= s.end {
			st.Leases++
		}
	}
	return st
}

// IsRunning reports whether the server is serving
func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.conn != nil
}

// MACForIP returns the hardware address of a device, "" if unknown
func (s *Server) MACForIP(ip net.IP) string {
	s.mu.RLock()
	mac := ""
	if s.conn != nil { // otherwise the router may have given out the address
		u := ipToU32(ip)
		if mac = s.staticI[u]; mac == "" {
			mac = s.byIP[u]
		}
	}
	s.mu.RUnlock()
	if mac == "" {
		mac = s.macOf(ip)
	}
	return mac
}

// IPForMAC returns the address that a device got here (nil if none)
func (s *Server) IPForMAC(mac string) net.IP {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.conn == nil {
		return nil
	}
	if ip := s.reserved(mac); ip != nil {
		return ip
	}
	if l := s.leases[mac]; l != nil && l.Expires >= time.Now().Unix() {
		return net.ParseIP(l.IP)
	}
	return nil
}

// HostnameForIP returns the name of a device that got its address here
func (s *Server) HostnameForIP(ip net.IP) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.conn == nil {
		return ""
	}
	u := ipToU32(ip)
	if sl := s.static[s.staticI[u]]; sl.Hostname != "" {
		return sl.Hostname
	}
	if l := s.leases[s.byIP[u]]; l != nil {
		return l.Hostname
	}
	return ""
}

// IPsForHostname returns the addresses of the devices with a host name
func (s *Server) IPsForHostname(host string) []net.IP {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.conn == nil {
		return nil
	}
	var out []net.IP
	now := time.Now().Unix()
	for _, sl := range s.static {
		if strings.EqualFold(sl.Hostname, host) {
			out = append(out, net.ParseIP(sl.IP))
		}
	}
	for mac, l := range s.leases {
		if _, static := s.static[mac]; !static && l.Expires >= now && strings.EqualFold(l.Hostname, host) {
			out = append(out, net.ParseIP(l.IP))
		}
	}
	return out
}

// ---------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------

func (s *Server) saveLeases() {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return
	}
	list := make([]*Lease, 0, len(s.leases))
	for _, l := range s.leases {
		list = append(list, l)
	}
	data, err := json.MarshalIndent(list, "", " ")
	s.dirty = false
	s.mu.Unlock()
	if err == nil {
		err = config.WriteFileAtomic(s.leaseFile, data, 0600)
	}
	if err != nil {
		log.Printf("[DHCP] Failed to save leases: %v", err)
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
	}
}

func (s *Server) loadLeases() {
	data, err := os.ReadFile(s.leaseFile)
	if err != nil {
		return
	}
	var list []*Lease
	if err := json.Unmarshal(data, &list); err != nil {
		log.Printf("[DHCP] The lease file is damaged and is ignored: %v", err)
		return
	}
	for _, l := range list {
		if l == nil || l.MAC == "" || net.ParseIP(l.IP).To4() == nil {
			continue
		}
		l.MAC = normMAC(l.MAC)
		u := ipToU32(net.ParseIP(l.IP))
		if other := s.leases[s.byIP[u]]; other != nil {
			if other.Expires >= l.Expires {
				continue // the newest one counts
			}
			s.dropLease(other.MAC)
		}
		s.dropLease(l.MAC)
		s.leases[l.MAC] = l
		s.byIP[u] = l.MAC
	}
	s.dirty = false
}

// ---------------------------------------------------------------------
// Network interfaces (for the setup UI)
// ---------------------------------------------------------------------

// InterfaceInfo describes a network interface
type InterfaceInfo struct {
	Name    string   `json:"name"`
	MAC     string   `json:"mac"`
	Up      bool     `json:"up"`
	IPv4    []string `json:"ipv4"` // CIDR notation
	Gateway string   `json:"gateway_guess,omitempty"`
}

// Interfaces lists IPv4-capable interfaces
func Interfaces() []InterfaceInfo {
	var out []InterfaceInfo
	for _, iface := range netutil.Interfaces() {
		if iface.Loopback {
			continue
		}
		info := InterfaceInfo{Name: iface.Name, MAC: iface.MAC, Up: iface.Up}
		if iface.Gateway != nil {
			info.Gateway = iface.Gateway.String()
		}
		for _, a := range iface.Addrs {
			ip := a.IP.To4()
			if ip == nil || ip.IsLinkLocalUnicast() {
				continue
			}
			info.IPv4 = append(info.IPv4, a.String())
			if info.Gateway == "" {
				// Common home setups: the router is .1 of the subnet
				gw := ip.Mask(a.Mask).To4()
				gw[3] |= 1
				info.Gateway = gw.String()
			}
		}
		if len(info.IPv4) > 0 {
			out = append(out, info)
		}
	}
	return out
}
