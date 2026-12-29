package dnsserver

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/miekg/dns"
)

// virtual runs a test with its own clock: waiting takes no time and the
// results do not depend on the speed of the computer
func virtual(t *testing.T, test func(t *testing.T)) {
	synctest.Test(t, func(t *testing.T) {
		defer time.Sleep(time.Minute) // until unanswered queries have ended
		test(t)
	})
}

// server is an upstream with a certain behaviour
type server struct {
	name  string
	delay time.Duration
	rcode int
	err   error
	dead  bool // never answers
	wrong bool // answers another question
	bug   bool
	calls atomic.Int32
}

func (s *server) Address() string { return s.name }
func (s *server) Close()          {}
func (s *server) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	s.calls.Add(1)
	if s.bug {
		panic("a test of the safety net")
	}
	delay := s.delay
	if s.dead {
		delay = time.Hour
	}
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if s.err != nil {
		return nil, s.err
	}
	r := new(dns.Msg)
	r.SetRcode(m, s.rcode)
	if s.wrong {
		r.Question[0].Name = "evil.example."
	}
	return r, nil
}

func group(mode string, timeout time.Duration, main []*server, reserve ...*server) *upstreamGroup {
	g := &upstreamGroup{mode: mode, timeout: timeout}
	for _, s := range main {
		g.main = append(g.main, &tracked{up: s, lastUse: time.Now()})
	}
	for _, s := range reserve {
		g.fallback = append(g.fallback, &tracked{up: s, fallback: true, lastUse: time.Now()})
	}
	return g
}

// ask sends one query and returns who answered and how long it took
func ask(t *testing.T, g *upstreamGroup) (*dns.Msg, string, time.Duration) {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion("example.org.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	resp, up, err := g.exchange(ctx, m)
	if err != nil {
		t.Fatalf("%v (after %v)", err, time.Since(start))
	}
	return resp, up.Address(), time.Since(start)
}

func TestUnreachableServerCostsLittle(t *testing.T) {
	virtual(t, func(t *testing.T) {
		dead, good := &server{name: "dead", dead: true}, &server{name: "good"}
		g := group(config.UpstreamLoadBalance, 5*time.Second, []*server{dead, good})
		// The dead server used to be the fastest one
		g.main[0].ewma, g.main[0].measured = 1, true
		g.main[1].ewma, g.main[1].measured = 30, true
		if _, who, took := ask(t, g); who != "good" || took > 300*time.Millisecond {
			t.Errorf("answer of %s after %v", who, took)
		}
	})
}

func TestReserveServer(t *testing.T) {
	virtual(t, func(t *testing.T) {
		dead := []*server{{name: "a", dead: true}, {name: "b", dead: true}}
		reserve := &server{name: "reserve"}
		g := group(config.UpstreamLoadBalance, 200*time.Millisecond, dead, reserve)
		for range maxFailures {
			if _, who, _ := ask(t, g); who != "reserve" {
				t.Fatalf("answer of %s", who)
			}
		}
		// Now it is known that the others are down
		if _, who, took := ask(t, g); who != "reserve" || took > 100*time.Millisecond {
			t.Errorf("answer of %s after %v", who, took)
		}
		// They come back without anybody waiting for it
		synctest.Wait()
		dead[0].dead, dead[1].dead = false, false
		for end := time.Now().Add(4 * time.Second); !g.main[0].healthy() || !g.main[1].healthy(); {
			if time.Now().After(end) {
				t.Fatal("the servers are still regarded as down")
			}
			if _, _, took := ask(t, g); took > 100*time.Millisecond {
				t.Errorf("a query had to wait %v", took)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if _, who, _ := ask(t, g); who == "reserve" {
			t.Error("the reserve is used although the regular servers work")
		}
	})
}

func TestParallelDoesNotBlameSlowServers(t *testing.T) {
	virtual(t, func(t *testing.T) {
		fast, slow := &server{name: "fast"}, &server{name: "slow", delay: 80 * time.Millisecond}
		g := group(config.UpstreamParallel, time.Second, []*server{slow, fast})
		for range 4 {
			if _, who, took := ask(t, g); who != "fast" || took > 0 {
				t.Errorf("answer of %s after %v", who, took)
			}
		}
		time.Sleep(200 * time.Millisecond)
		if s := g.main[0].status(); s.Errors != 0 || s.Queries != 4 || !s.Healthy || s.AvgMs != 80 {
			t.Errorf("slow server: %+v", s)
		}
	})
}

func TestStrictOrder(t *testing.T) {
	virtual(t, func(t *testing.T) {
		first, second := &server{name: "first", delay: 700 * time.Millisecond}, &server{name: "second"}
		g := group(config.UpstreamSequential, 2*time.Second, []*server{first, second})
		if _, who, _ := ask(t, g); who != "first" || second.calls.Load() != 0 {
			t.Errorf("answer of %s, the second server was asked %d times", who, second.calls.Load())
		}
		first.err = errors.New("connection refused")
		if _, who, _ := ask(t, g); who != "second" {
			t.Errorf("answer of %s", who)
		}
	})
}

func TestRefusalsAndFailures(t *testing.T) {
	virtual(t, func(t *testing.T) {
		bad := func(rcode int) *server { return &server{name: dns.RcodeToString[rcode], rcode: rcode} }

		// A server that refuses is no reason to give up
		good := &server{name: "good", delay: 10 * time.Millisecond}
		g := group(config.UpstreamSequential, time.Second, []*server{bad(dns.RcodeRefused), good})
		if r, who, _ := ask(t, g); who != "good" || r.Rcode != dns.RcodeSuccess {
			t.Errorf("%s: %v", who, r)
		}
		// Two servers cannot resolve the domain: it is broken
		third := &server{name: "third"}
		g = group(config.UpstreamSequential, time.Second, []*server{bad(dns.RcodeServerFailure), bad(dns.RcodeServerFailure), third})
		if r, _, _ := ask(t, g); r.Rcode != dns.RcodeServerFailure || third.calls.Load() != 0 {
			t.Errorf("%v, third server asked %d times", r, third.calls.Load())
		}
		// The only server is not asked again for the same failure …
		only := bad(dns.RcodeServerFailure)
		if r, _, _ := ask(t, group(config.UpstreamLoadBalance, time.Second, []*server{only})); r.Rcode != dns.RcodeServerFailure || only.calls.Load() != 1 {
			t.Errorf("%v after %d calls", r, only.calls.Load())
		}
		// … and the time spent on a broken domain does not make it look slow
		slow := &server{name: "slow domain", rcode: dns.RcodeServerFailure, delay: 900 * time.Millisecond}
		g = group(config.UpstreamLoadBalance, time.Second, []*server{slow})
		ask(t, g)
		if st := g.main[0].status(); st.Queries != 1 || st.Errors != 0 || st.AvgMs != 0 {
			t.Errorf("after a broken domain: %+v", st)
		}
		// … but after a lost packet
		lossy := &lossyServer{}
		g = group(config.UpstreamLoadBalance, 3*time.Second, nil)
		g.main = []*tracked{{up: lossy}}
		if _, _, took := ask(t, g); took > 2*time.Second {
			t.Errorf("lost packet: %v", took)
		}
		// Answers to other questions are not accepted
		forged := &server{name: "forged", wrong: true}
		g = group(config.UpstreamSequential, time.Second, []*server{forged, good})
		if _, who, _ := ask(t, g); who != "good" || g.main[0].status().Errors != 1 {
			t.Errorf("forged answer accepted from %s", who)
		}
	})
}

// lossyServer loses the first packet
type lossyServer struct{ n atomic.Int32 }

func (l *lossyServer) Address() string { return "lossy" }
func (l *lossyServer) Close()          {}
func (l *lossyServer) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	return (&server{dead: l.n.Add(1) == 1}).Exchange(ctx, m)
}

// Servers close connections that are idle for a while. All connections in
// the pool are then unusable.
func TestDoTIdleConnections(t *testing.T) {
	t.Parallel()
	cert, key, err := netutil.GenerateSelfSigned(t.TempDir(), []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Clean(cert), filepath.Clean(key))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const parallel = 4
	var mu sync.Mutex
	var connections []net.Conn
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(connections)
	}
	allOpen := make(chan struct{}) // the first answers wait for all connections
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections = append(connections, c)
			if len(connections) == parallel {
				close(allOpen)
			}
			mu.Unlock()
			go func() {
				defer c.Close()
				dc := &dns.Conn{Conn: c}
				for {
					q, err := dc.ReadMsg()
					if err != nil {
						return
					}
					<-allOpen
					r := new(dns.Msg)
					r.SetReply(q)
					dc.WriteMsg(r)
				}
			}()
		}
	}()

	p, err := config.ParseUpstream("tls://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	up := newDoTUpstream(p, "test", nil, 20*time.Second)
	up.tlsConf.InsecureSkipVerify = true
	defer up.Close()
	query := func() error {
		m := new(dns.Msg)
		m.SetQuestion("example.org.", dns.TypeA)
		_, err := up.Exchange(context.Background(), m)
		return err
	}
	var wg sync.WaitGroup
	for range parallel {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := query(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if err := query(); err != nil || count() != parallel {
		t.Errorf("connections are not reused: %v, %d opened", err, count())
	}
	mu.Lock()
	for _, c := range connections {
		c.Close()
	}
	mu.Unlock()
	if err := query(); err != nil || count() != parallel+1 {
		t.Errorf("after the server closed the connections: %v, %d opened", err, count())
	}
}
