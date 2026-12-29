package dnsserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/crash"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/miekg/dns"
)

// Upstream is a DNS server queries are forwarded to
type Upstream interface {
	Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error)
	Address() string
	Close()
}

// newUpstream creates an upstream from its configuration string
func newUpstream(raw string, resolver *net.Resolver, timeout time.Duration) (Upstream, error) {
	p, err := config.ParseUpstream(raw)
	if err != nil {
		return nil, err
	}
	label := strings.TrimSpace(raw)
	switch p.Kind {
	case config.UpstreamUDP, config.UpstreamTCP:
		return newPlainUpstream(p, label, timeout), nil
	case config.UpstreamDoT:
		return newDoTUpstream(p, label, resolver, timeout), nil
	case config.UpstreamDoH:
		return newDoHUpstream(p, resolver, timeout), nil
	}
	return nil, fmt.Errorf("unsupported upstream %q", raw)
}

// ---------------------------------------------------------------------
// Plain DNS (UDP with TCP fallback, or TCP only)
// ---------------------------------------------------------------------

type plainUpstream struct {
	addr    string
	label   string
	tcpOnly bool
	udp     *dns.Client
	tcp     *dns.Client
}

func newPlainUpstream(p config.ParsedUpstream, label string, timeout time.Duration) *plainUpstream {
	return &plainUpstream{
		addr:    p.Address(),
		label:   label,
		tcpOnly: p.Kind == config.UpstreamTCP,
		udp:     &dns.Client{Net: "udp", Timeout: timeout, UDPSize: dns.DefaultMsgSize},
		tcp:     &dns.Client{Net: "tcp", Timeout: timeout},
	}
}

func (u *plainUpstream) Address() string { return u.label }
func (u *plainUpstream) Close()          {}

func (u *plainUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	if !u.tcpOnly {
		resp, _, err := u.udp.ExchangeContext(ctx, m, u.addr)
		if err != nil {
			return nil, err
		}
		if !resp.Truncated {
			return resp, nil
		}
		// Truncated: retry over TCP to get the full answer
	}
	resp, _, err := u.tcp.ExchangeContext(ctx, m, u.addr)
	return resp, err
}

// ---------------------------------------------------------------------
// DNS-over-TLS with connection reuse
// ---------------------------------------------------------------------

type dotUpstream struct {
	host     string // TLS server name
	port     string
	label    string
	resolver *net.Resolver
	timeout  time.Duration
	tlsConf  *tls.Config

	mu   sync.Mutex
	idle []*dns.Conn
}

const dotMaxIdle = 4

func newDoTUpstream(p config.ParsedUpstream, label string, resolver *net.Resolver, timeout time.Duration) *dotUpstream {
	return &dotUpstream{
		host:     p.Host,
		port:     p.Port,
		label:    label,
		resolver: resolver,
		timeout:  timeout,
		tlsConf: &tls.Config{
			ServerName:         p.Host,
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: tls.NewLRUClientSessionCache(16),
		},
	}
}

func (u *dotUpstream) Address() string { return u.label }

// Close closes the idle connections
func (u *dotUpstream) Close() {
	u.mu.Lock()
	for _, c := range u.idle {
		c.Close()
	}
	u.idle = nil
	u.mu.Unlock()
}

func (u *dotUpstream) get() *dns.Conn {
	u.mu.Lock()
	defer u.mu.Unlock()
	if n := len(u.idle); n > 0 {
		c := u.idle[n-1]
		u.idle = u.idle[:n-1]
		return c
	}
	return nil
}

func (u *dotUpstream) put(c *dns.Conn) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.idle) >= dotMaxIdle {
		c.Close()
		return
	}
	u.idle = append(u.idle, c)
}

func (u *dotUpstream) dial(ctx context.Context) (*dns.Conn, error) {
	d := &net.Dialer{Timeout: u.timeout, Resolver: u.resolver, KeepAlive: 30 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.host, u.port))
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, u.tlsConf)
	hctx, cancel := context.WithTimeout(ctx, u.timeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, err
	}
	return &dns.Conn{Conn: tc}, nil
}

func (u *dotUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	if conn := u.get(); conn != nil {
		if resp, err := u.exchangeOn(ctx, conn, m); err == nil {
			u.put(conn)
			return resp, nil
		}
		conn.Close()
		// Servers close idle connections; the others are as old as this one
		u.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	conn, err := u.dial(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := u.exchangeOn(ctx, conn, m)
	if err != nil {
		conn.Close()
		return nil, err
	}
	u.put(conn)
	return resp, nil
}

func (u *dotUpstream) exchangeOn(ctx context.Context, conn *dns.Conn, m *dns.Msg) (*dns.Msg, error) {
	deadline := time.Now().Add(u.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if err := conn.WriteMsg(m); err != nil {
		return nil, err
	}
	for {
		resp, err := conn.ReadMsg()
		if err != nil {
			return nil, err
		}
		if resp.Id == m.Id {
			return resp, nil
		}
		// stale answer of an earlier, timed-out query: skip it
	}
}

// ---------------------------------------------------------------------
// DNS-over-HTTPS (HTTP/2, connection reuse)
// ---------------------------------------------------------------------

type dohUpstream struct {
	url    string
	client *http.Client
}

func newDoHUpstream(p config.ParsedUpstream, resolver *net.Resolver, timeout time.Duration) *dohUpstream {
	dialer := &net.Dialer{Timeout: timeout, Resolver: resolver, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: timeout,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     5 * time.Minute,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(16)},
		// Notice connections that died silently (sleep mode, other Wi-Fi)
		HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 5 * time.Second},
	}
	return &dohUpstream{url: p.URL, client: &http.Client{Transport: tr, Timeout: timeout}}
}

func (u *dohUpstream) Address() string { return u.url }

func (u *dohUpstream) Close() {
	if tr, ok := u.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func (u *dohUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	// RFC 8484 §4.1: use ID 0 for cache friendliness
	id := m.Id
	m.Id = 0
	packed, err := m.Pack()
	m.Id = id
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	// Not sent, but allows to repeat the request on a new connection when the
	// server has just closed the old one
	req.Header["Idempotency-Key"] = []string{}
	resp, err := u.client.Do(req)
	if err != nil {
		u.Close() // the next query starts with a new connection
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("DoH server returned %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, fmt.Errorf("invalid DoH response: %w", err)
	}
	out.Id = id
	return out, nil
}

// ---------------------------------------------------------------------
// Upstream groups: modes, health and statistics
// ---------------------------------------------------------------------

const (
	// A server that fails this often in a row is not used for a while
	maxFailures = 3
	maxBackoff  = time.Minute

	// How long to wait for a server before the next one is asked as well
	minPatience     = 250 * time.Millisecond
	maxPatience     = 1500 * time.Millisecond
	reservePatience = 2 * time.Second // the last server before the reserve

	// Servers that were not used for this long are measured again
	remeasure = 5 * time.Minute
)

// UpstreamStatus describes the health of one upstream
type UpstreamStatus struct {
	Address     string  `json:"address"`
	Queries     int64   `json:"queries"`
	Errors      int64   `json:"errors"`
	AvgMs       float64 `json:"avg_ms"`
	Healthy     bool    `json:"healthy"`
	LastError   string  `json:"last_error,omitempty"`
	LastErrorAt int64   `json:"last_error_at,omitempty"`
	Fallback    bool    `json:"fallback,omitempty"`
}

type tracked struct {
	up       Upstream
	fallback bool

	mu         sync.Mutex
	ewma       float64 // ms
	measured   bool    // ewma is based on at least one answer
	queries    int64
	errors     int64
	failStreak int
	retryAt    time.Time // while the server is down: when to look again
	lastUse    time.Time
	lastErr    string
	lastErrAt  time.Time
}

func (t *tracked) healthy() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.failStreak < maxFailures
}

// due reports whether the server should get a query in the background: a
// server that is down to notice when it works again, an idle one to know its
// current speed. It returns true only once per period.
func (t *tracked) due(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failStreak >= maxFailures {
		if now.Before(t.retryAt) {
			return false
		}
		t.retryAt = now.Add(maxBackoff)
	} else if now.Sub(t.lastUse) < remeasure {
		return false
	}
	t.lastUse = now
	return true
}

func (t *tracked) latency() float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.measured {
		return 50 // optimistic default for untried upstreams
	}
	return t.ewma
}

// patience is how long an answer of this server normally takes at most
func (t *tracked) patience() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.measured {
		return 2 * minPatience // the first query also has to connect
	}
	d := time.Duration(2*t.ewma+100) * time.Millisecond
	return min(max(d, minPatience), maxPatience)
}

func (t *tracked) record(d time.Duration, err error) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.queries++
	t.lastUse = now
	ms := float64(d.Microseconds()) / 1000
	if err != nil {
		t.errors++
		t.failStreak++
		t.lastErr, t.lastErrAt = err.Error(), now
		if t.failStreak >= maxFailures {
			// Circuit breaker: back off exponentially
			backoff := time.Duration(1<<min(t.failStreak-maxFailures, 6)) * time.Second
			t.retryAt = now.Add(min(backoff, maxBackoff))
		}
		ms += 1000 // errors count as slow answers for load balancing
	} else {
		t.failStreak = 0
	}
	if t.measured {
		ms = t.ewma*0.8 + ms*0.2
	}
	t.ewma, t.measured = ms, true
}

// recordFailure counts an answer without a result. The time it took says
// something about the servers of the domain, not about this one.
func (t *tracked) recordFailure() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.queries++
	t.failStreak = 0
	t.lastUse = time.Now()
}

func (t *tracked) status() UpstreamStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := UpstreamStatus{
		Address:  t.up.Address(),
		Queries:  t.queries,
		Errors:   t.errors,
		AvgMs:    t.ewma,
		Healthy:  t.failStreak < maxFailures,
		Fallback: t.fallback,
	}
	if t.lastErr != "" {
		s.LastError, s.LastErrorAt = t.lastErr, t.lastErrAt.Unix()
	}
	return s
}

// upstreamGroup resolves queries using a set of upstreams
type upstreamGroup struct {
	key      string // everything the group was made from
	id       string // names the servers in cache keys
	mode     string
	timeout  time.Duration
	main     []*tracked
	fallback []*tracked
}

func groupKey(main, fallback []string, mode string, timeout time.Duration) string {
	return fmt.Sprintf("%s|%s|%s|%s", strings.Join(main, ","), strings.Join(fallback, ","), mode, timeout)
}

func newUpstreamGroup(main, fallback []string, mode string, timeout time.Duration, resolver *net.Resolver) (*upstreamGroup, []error) {
	h := fnv.New64a()
	h.Write([]byte(strings.Join(main, ",") + "|" + strings.Join(fallback, ",")))
	g := &upstreamGroup{
		key:     groupKey(main, fallback, mode, timeout),
		id:      strconv.FormatUint(h.Sum64(), 36),
		mode:    mode,
		timeout: timeout,
	}
	var errs []error
	add := func(list []string, fallback bool) (out []*tracked) {
		for _, raw := range list {
			up, err := newUpstream(raw, resolver, timeout)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			out = append(out, &tracked{up: up, fallback: fallback})
		}
		return out
	}
	g.main, g.fallback = add(main, false), add(fallback, true)
	return g, errs
}

func (g *upstreamGroup) close() {
	for _, t := range g.main {
		t.up.Close()
	}
	for _, t := range g.fallback {
		t.up.Close()
	}
}

// Errors of the upstream servers
var (
	errNoUpstreams = errors.New("no upstream DNS servers configured")
	errRefused     = errors.New("the server refuses the query")
	errServFail    = errors.New("the server could not resolve the name")
	errMismatch    = errors.New("the answer belongs to another question")
	errInternal    = errors.New("internal error, see the log")
)

// attempt is one step of a plan
type attempt struct {
	t    *tracked
	wait time.Duration // the next server is asked when no answer came by then
}

// plan decides in which order the servers are asked: working servers
// first, then the reserve, and those that failed lately as a last resort.
func (g *upstreamGroup) plan() []attempt {
	split := func(list []*tracked) (up, down []*tracked) {
		for _, t := range list {
			if t.healthy() {
				up = append(up, t)
			} else {
				down = append(down, t)
			}
		}
		return up, down
	}
	mainUp, mainDown := split(g.main)
	reserveUp, reserveDown := split(g.fallback)

	steps := make([]attempt, 0, len(g.main)+len(g.fallback)+1)
	add := func(list []*tracked, wait func(*tracked) time.Duration) {
		for _, t := range list {
			steps = append(steps, attempt{t, wait(t)})
		}
	}
	patience := (*tracked).patience
	switch g.mode {
	case config.UpstreamParallel:
		add(mainUp, func(*tracked) time.Duration { return 0 })
	case config.UpstreamSequential:
		// The order is the wish of the user: the next server is asked only
		// when this one fails
		add(mainUp, func(*tracked) time.Duration { return g.timeout })
	default:
		sortByLatency(mainUp)
		add(mainUp, patience)
	}
	// Reserve servers often are not encrypted: give the regular ones a chance
	if n := len(steps); n > 0 && len(reserveUp)+len(mainDown)+len(reserveDown) > 0 {
		steps[n-1].wait = max(steps[n-1].wait, reservePatience)
	}
	add(reserveUp, patience)
	add(mainDown, patience)
	add(reserveDown, patience)
	if len(steps) == 1 {
		// Nobody else can help when a packet gets lost
		steps[0].wait = max(steps[0].wait, time.Second)
		steps = append(steps, steps[0])
	}
	return steps
}

// sortByLatency orders by a randomized latency estimate: fast servers get
// most queries, similar ones share them
func sortByLatency(list []*tracked) {
	if len(list) < 2 {
		return
	}
	score := make(map[*tracked]float64, len(list))
	for _, t := range list {
		score[t] = t.latency() * (0.5 + rand.Float64())
	}
	sort.Slice(list, func(i, j int) bool { return score[list[i]] < score[list[j]] })
}

// exchange resolves m and returns the answer and the upstream that gave it.
//
// The next server of the plan is asked when the current one fails or takes
// longer than usual, so a server that is blocked or unreachable costs a
// fraction of a second instead of the complete timeout. The first answer
// wins. The others finish in the background, which keeps their speed and
// their failures up to date.
func (g *upstreamGroup) exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, Upstream, error) {
	steps := g.plan()
	if len(steps) == 0 {
		return nil, nil, errNoUpstreams
	}
	g.measure(steps, m)

	type result struct {
		t    *tracked
		resp *dns.Msg
		err  error
	}
	results := make(chan result, len(steps))
	next, running := 0, 0
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	start := func() {
		for next < len(steps) {
			s := steps[next]
			next++
			running++
			go func() {
				resp, err := g.try(ctx, s.t, m)
				results <- result{s.t, resp, err}
			}()
			if s.wait > 0 {
				timer.Reset(s.wait)
				return
			}
		}
	}
	start()

	var refusal result // an answer without a result, better than none
	unresolved := 0
	var lastErr error
	for {
		select {
		case r := <-results:
			if r.err == nil {
				return r.resp, r.t.up, nil
			}
			running--
			lastErr = fmt.Errorf("%s: %w", r.t.up.Address(), r.err)
			if r.resp != nil {
				refusal = r
				if next < len(steps) && steps[next].t == r.t {
					return r.resp, r.t.up, nil // the only server would say the same again
				}
				// The problem is the domain when two servers cannot resolve it
				if errors.Is(r.err, errServFail) {
					if unresolved++; unresolved == 2 {
						return r.resp, r.t.up, nil
					}
				}
			}
			switch {
			case next < len(steps) && (running == 0 || !steps[next].t.fallback):
				start()
			case next == len(steps) && running == 0:
				if refusal.resp != nil {
					return refusal.resp, refusal.t.up, nil
				}
				return nil, nil, lastErr
			}
		case <-timer.C:
			start()
		case <-ctx.Done():
			if refusal.resp != nil {
				return refusal.resp, refusal.t.up, nil
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("no answer from %s: %w", steps[0].t.up.Address(), netutil.ExplainNetError(ctx.Err()))
			}
			return nil, nil, lastErr
		}
	}
}

// measure sends a copy of the query to servers that were not used for a
// while. Nobody waits for the answers.
func (g *upstreamGroup) measure(steps []attempt, m *dns.Msg) {
	now := time.Now()
	for _, s := range steps {
		if s.t == steps[0].t {
			continue // is asked now anyway
		}
		if s.t.healthy() && (g.mode != config.UpstreamLoadBalance || s.t.fallback) {
			continue // the speed does not matter
		}
		if s.t.due(now) {
			go g.try(context.Background(), s.t, m)
		}
	}
}

// try sends the query to one server. It is not cancelled when another
// server answers first or the client gives up.
func (g *upstreamGroup) try(ctx context.Context, t *tracked, m *dns.Msg) (resp *dns.Msg, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			crash.Report("DNS server "+t.up.Address(), rec)
			resp, err = nil, errInternal
		}
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.timeout)
	defer cancel()
	start := time.Now()
	resp, err = t.up.Exchange(ctx, m.Copy())
	switch {
	case err != nil:
		resp, err = nil, netutil.ExplainNetError(err)
	case resp == nil:
		err = errors.New("empty response")
	case !sameQuestion(m, resp):
		resp, err = nil, errMismatch
	case resp.Rcode == dns.RcodeRefused:
		err = errRefused
	case failed(resp):
		// The server works, but another one may know more
		t.recordFailure()
		return resp, errServFail
	}
	t.record(time.Since(start), err)
	return resp, err
}

// sameQuestion protects against mixed-up and forged answers
func sameQuestion(req, resp *dns.Msg) bool {
	if len(resp.Question) == 0 {
		return true // allowed in error messages
	}
	a, b := req.Question[0], resp.Question[0]
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
}

func (g *upstreamGroup) statuses() []UpstreamStatus {
	out := make([]UpstreamStatus, 0, len(g.main)+len(g.fallback))
	for _, t := range g.main {
		out = append(out, t.status())
	}
	for _, t := range g.fallback {
		out = append(out, t.status())
	}
	return out
}
