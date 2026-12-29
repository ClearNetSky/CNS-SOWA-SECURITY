package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/auth"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/devices"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/dhcp"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/dnsserver"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/stats"
	"github.com/miekg/dns"
)

const testPassword = "correct horse battery"

// env is a complete server that never leaves this computer
type env struct {
	t      *testing.T
	cfg    *config.Config
	dns    *dnsserver.Server
	stats  *stats.Collector
	url    string
	host   string
	cookie *http.Cookie

	handover func() error
}

func freePort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 20; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		ln.Close()
		if err == nil {
			pc.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

const installCommand = "./sowa-security service install"

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	err = cfg.Update(func(c *config.Config) {
		c.DNS.BindHost, c.DNS.Port = "127.0.0.1", freePort(t)
		c.DNS.Upstreams, c.DNS.FallbackServers = []string{"127.0.0.1:1"}, nil
		c.Filtering.SafeBrowsing = false
		c.Filtering.AutoUpdateInterval = 0
		for i := range c.Filtering.BlockLists {
			c.Filtering.BlockLists[i].Enabled = false
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	collector := stats.NewCollector(dir, cfg)
	filter := filtering.New(cfg, dir, filtering.NewListStore(dir, http.DefaultClient))
	filter.Start()
	t.Cleanup(filter.Stop)
	leases := dhcp.New(cfg, dir)
	names := devices.New(leases)
	filter.SetClientInfo(names)
	server := dnsserver.New(cfg, filter, collector)
	server.SetLocalNames(names)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Stop)
	manager := auth.New(cfg)
	t.Cleanup(manager.Stop)

	e := &env{t: t, cfg: cfg, dns: server, stats: collector}
	s := New(Deps{Config: cfg, DNS: server, Filter: filter, DHCP: leases, Names: names, Stats: collector, Auth: manager, Install: installCommand,
		Handover: func() error { return e.handover() }})
	s.updates.url = "http://127.0.0.1:1"
	web := httptest.NewServer(s.Handler())
	t.Cleanup(web.Close)
	e.url, e.host = web.URL, strings.TrimPrefix(web.URL, "http://")
	return e
}

type reply struct {
	status int
	body   []byte
	header http.Header
	err    apiError
}

// raw sends a request; headers override the defaults of the interface
func (e *env) raw(method, path string, body interface{}, headers map[string]string) reply {
	e.t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, e.url+path, r)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set(csrfHeader, "1")
	if e.cookie != nil {
		req.AddCookie(e.cookie)
	}
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
		} else if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	out := reply{status: res.StatusCode, body: data, header: res.Header}
	_ = json.Unmarshal(data, &out.err)
	return out
}

// call sends a request that has to succeed and decodes the answer into out
func (e *env) call(method, path string, body, out interface{}) {
	e.t.Helper()
	r := e.raw(method, path, body, nil)
	if r.status != http.StatusOK {
		e.t.Fatalf("%s %s: status %d: %s", method, path, r.status, r.body)
	}
	if out != nil {
		if err := json.Unmarshal(r.body, out); err != nil {
			e.t.Fatalf("%s %s: %v in %s", method, path, err, r.body)
		}
	}
}

// refuse sends a request that has to fail with a status and an error field
func (e *env) refuse(method, path string, body interface{}, status int, field string) {
	e.t.Helper()
	if r := e.raw(method, path, body, nil); r.status != status || r.err.Field != field || r.err.Error == "" {
		e.t.Errorf("%s %s %v: got status %d field %q (%s), want %d %q", method, path, body, r.status, r.err.Field, r.err.Error, status, field)
	}
}

// One server for all parts: creating accounts is slow on purpose
func TestAPI(t *testing.T) {
	e := newEnv(t)
	for _, part := range []struct {
		name string
		run  func(*testing.T, *env)
	}{
		{"setup", testSetup}, {"sessions", testSessions}, {"window", testWindow}, {"static files", testStatic}, {"lists", testLists}, {"suggested list", testSuggestion}, {"rules", testRules},
		{"rewrites", testRewrites}, {"clients", testClients}, {"pause", testPause}, {"family", testFamily}, {"changes together", testTogether}, {"DNS settings", testDNS}, {"DHCP", testDHCP}, {"backup", testBackup}, {"presets", testPresets},
	} {
		ok := t.Run(part.name, func(t *testing.T) { e.t = t; part.run(t, e) })
		if !ok && part.name == "setup" {
			return
		}
	}
}

func testSetup(t *testing.T, e *env) {
	var status struct{ Configured, Authenticated bool }
	e.call("GET", "/api/auth/status", nil, &status)
	if status.Configured || status.Authenticated {
		t.Fatalf("fresh installation reports %+v", status)
	}
	if r := e.raw("GET", "/api/status", nil, nil); r.status != http.StatusForbidden || r.err.Code != "setup_required" {
		t.Errorf("before the setup: %d %s", r.status, r.body)
	}

	good := credentials{"admin", testPassword}
	for _, origin := range []string{"https://evil.example", "null"} {
		if r := e.raw("POST", "/api/auth/setup", good, map[string]string{"Origin": origin}); r.status != http.StatusForbidden {
			t.Errorf("a page of %s could create the account: %d", origin, r.status)
		}
	}
	// A web site whose name points to this server must not do it either
	if r := e.raw("POST", "/api/auth/setup", good, map[string]string{"Host": "evil.example"}); r.status != http.StatusForbidden || r.err.Code != "local_only" {
		t.Errorf("setup by a public name: %d %s", r.status, r.body)
	}
	e.refuse("POST", "/api/auth/setup", credentials{"admin", "short"}, 400, "password")
	e.refuse("POST", "/api/auth/setup", credentials{"not valid!", testPassword}, 400, "username")

	r := e.raw("POST", "/api/auth/setup", good, map[string]string{"Origin": e.url})
	if r.status != http.StatusOK {
		t.Fatalf("setup: %d %s", r.status, r.body)
	}
	cookies := (&http.Response{Header: r.header}).Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Name != sessionCookie {
		t.Fatalf("unexpected cookies %v", cookies)
	}
	e.cookie = cookies[0]
	if r := e.raw("POST", "/api/auth/setup", good, nil); r.status != http.StatusConflict {
		t.Errorf("second setup: %d", r.status)
	}
}

func testSessions(t *testing.T, e *env) {
	change := map[string]bool{"enabled": true}
	cookie := e.cookie
	e.cookie = nil
	if r := e.raw("GET", "/api/status", nil, nil); r.status != http.StatusUnauthorized || r.err.Code != "unauthorized" {
		t.Errorf("without a session: %d %s", r.status, r.body)
	}
	if r := e.raw("POST", "/api/auth/login", credentials{"admin", "wrong password"}, nil); r.status != http.StatusUnauthorized || r.err.Code != "invalid_login" {
		t.Errorf("wrong password: %d %s", r.status, r.body)
	}
	e.cookie = cookie
	for name, headers := range map[string]map[string]string{
		"no header":      {csrfHeader: ""},
		"foreign origin": {"Origin": "http://evil.example"},
	} {
		if r := e.raw("POST", "/api/protection", change, headers); r.status != http.StatusForbidden || r.err.Code != "csrf" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	e.call("POST", "/api/protection", change, nil)

	var list []struct {
		ID      string
		Current bool
	}
	e.call("GET", "/api/auth/sessions", nil, &list)
	if len(list) != 1 || !list[0].Current {
		t.Errorf("sessions: %+v", list)
	}
	e.refuse("DELETE", "/api/auth/sessions?id=unknown", nil, 404, "")
	e.refuse("POST", "/api/auth/password", map[string]string{"current": "wrong password", "new": testPassword}, 400, "current")
	e.refuse("GET", "/api/no-such-endpoint", nil, 404, "")
	if r := e.raw("PATCH", "/api/status", nil, nil); r.status != http.StatusMethodNotAllowed {
		t.Errorf("wrong method: %d", r.status)
	}

	var st struct {
		You struct {
			IP    string
			Local bool
		}
	}
	e.call("GET", "/api/status", nil, &st)
	if st.You.IP != "127.0.0.1" || !st.You.Local {
		t.Errorf("visitor: %+v", st.You)
	}
}

func testStatic(t *testing.T, e *env) {
	for path, ctype := range map[string]string{"/": "text/html", "/js/app.js": "text/javascript", "/css/style.css": "text/css", "/img/logo.svg": "image/svg+xml", "/img/icon.png": "image/png", "/some/page": "text/html"} {
		r := e.raw("GET", path, nil, nil)
		if r.status != http.StatusOK || !strings.HasPrefix(r.header.Get("Content-Type"), ctype) {
			t.Errorf("%s: %d %s", path, r.status, r.header.Get("Content-Type"))
		}
		if r.header.Get("Content-Security-Policy") == "" || r.header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: security headers are missing", path)
		}
		if r.header.Get("Strict-Transport-Security") != "" {
			t.Errorf("%s: HSTS would lock users out", path)
		}
	}
	if r := e.raw("GET", "/js/missing.js", nil, nil); r.status != http.StatusNotFound {
		t.Errorf("missing file: %d", r.status)
	}
	etag := e.raw("GET", "/css/style.css", nil, nil).header.Get("ETag")
	if r := e.raw("GET", "/css/style.css", nil, map[string]string{"If-None-Match": etag}); r.status != http.StatusNotModified {
		t.Errorf("unchanged file: %d", r.status)
	}
}

type listsReply struct {
	Blocklists, Allowlists []listView
}

func testLists(t *testing.T, e *env) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/list.txt":
			fmt.Fprint(w, "||ads.example^\n||tracker.example^\nexample.net##.banner\n")
		case "/slow.txt":
			time.Sleep(300 * time.Millisecond)
			fmt.Fprint(w, "||slow.example^\n")
		case "/page.txt":
			fmt.Fprint(w, "<!DOCTYPE html><html><body>Not a list</body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer source.Close()

	long := strings.Repeat("Длинное имя ", 20)
	var added struct {
		ID    string
		Rules int
	}
	e.call("POST", "/api/filtering/lists", map[string]interface{}{"kind": "block", "url": source.URL + "/list.txt", "name": long}, &added)
	if added.Rules != 2 {
		t.Errorf("rules: %d", added.Rules)
	}
	for path, status := range map[string]int{"/list.txt": 409, "/page.txt": 400, "/missing.txt": 400} {
		e.refuse("POST", "/api/filtering/lists", map[string]string{"kind": "block", "url": source.URL + path}, status, "")
	}
	e.refuse("POST", "/api/filtering/lists", map[string]string{"kind": "block", "url": ""}, 400, "url")

	find := func() (list listView, enabled int) {
		var all listsReply
		e.call("GET", "/api/filtering", nil, &all)
		for _, l := range all.Blocklists {
			if l.ID == added.ID {
				list = l
			}
			if l.Enabled {
				enabled++
			}
		}
		return
	}
	l, _ := find()
	if n := len([]rune(l.Name)); n > 120 || strings.ContainsRune(l.Name, '\uFFFD') || !strings.HasPrefix(l.Name, "Длинное имя") {
		t.Errorf("name was cut badly (%d characters): %q", n, l.Name)
	}

	var all listsReply
	e.call("GET", "/api/filtering", nil, &all)
	builtin := ""
	for _, l := range all.Blocklists {
		if l.Default {
			builtin = l.ID
			break
		}
	}
	var changed struct{ Changed int }
	e.call("PUT", "/api/filtering/lists", map[string]interface{}{"ids": []string{added.ID, "unknown"}, "enabled": false}, &changed)
	if _, enabled := find(); changed.Changed != 1 || enabled != 0 {
		t.Errorf("switching several lists: changed %d, enabled %d", changed.Changed, enabled)
	}
	// Two windows add the same list at the same time
	twice := make(chan int, 2)
	for range cap(twice) {
		go func() {
			twice <- e.raw("POST", "/api/filtering/lists", map[string]string{"kind": "allow", "url": source.URL + "/slow.txt"}, nil).status
		}()
	}
	if a, b := <-twice, <-twice; a+b != 200+409 || len(e.cfg.Snapshot().Filtering.WhiteLists) != 1 {
		t.Errorf("added twice: %d %d %+v", a, b, e.cfg.Snapshot().Filtering.WhiteLists)
	}
	e.call("DELETE", "/api/filtering/lists/"+e.cfg.Snapshot().Filtering.WhiteLists[0].ID, nil, nil)

	e.refuse("PUT", "/api/filtering/lists/"+builtin, map[string]string{"url": "https://example.com/x.txt"}, 400, "")
	e.refuse("PUT", "/api/filtering/lists/"+added.ID, map[string]string{"name": "  "}, 400, "name")
	e.call("DELETE", "/api/filtering/lists/"+added.ID, nil, nil)
	e.refuse("DELETE", "/api/filtering/lists/"+added.ID, nil, 404, "")
}

// answeringServer is a DNS server that gives the same address for every name
func answeringServer(t *testing.T, ip string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if q := r.Question[0]; q.Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)}}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// A program in a window warns as soon as somebody depends on it
func testWindow(t *testing.T, e *env) {
	status := func() (out struct {
		Install string
		Fragile bool
	}) {
		t.Helper()
		e.call("GET", "/api/status", nil, &out)
		return out
	}
	query := func(ago time.Duration) {
		e.stats.Record(stats.Entry{Time: time.Now().Add(-ago), Client: "192.0.2.7", Domain: "example.org", QType: "A"})
	}
	query(48 * time.Hour)
	if st := status(); st.Install != installCommand || st.Fragile {
		t.Errorf("nobody used the server today: %+v", st)
	}
	query(time.Hour)
	if !status().Fragile {
		t.Error("a device uses the server")
	}

	var info struct{ Handover bool }
	if e.call("GET", "/api/system/info", nil, &info); !info.Handover {
		t.Error("the service cannot be installed on this computer")
	}
	asked, answer := make(chan bool), make(chan error)
	e.handover = func() error { asked <- true; return <-answer }
	first := make(chan reply)
	go func() { first <- e.raw("POST", "/api/system/service", nil, nil) }()
	<-asked
	e.refuse("POST", "/api/system/service", nil, http.StatusConflict, "")
	answer <- errors.New("the permission was not given")
	if r := <-first; r.status != http.StatusConflict || r.err.Error != "the permission was not given" {
		t.Errorf("refused: %d %s", r.status, r.body)
	}
	e.handover = func() error { return nil }
	e.call("POST", "/api/system/service", nil, nil)
	e.call("POST", "/api/stats/reset", nil, nil) // the other parts do not expect that device
}

func testSuggestion(t *testing.T, e *env) {
	suggested := func() *suggestion {
		t.Helper()
		for range 500 {
			var st struct {
				Filtering struct {
					Updating bool
					Suggest  *suggestion
				}
			}
			if e.call("GET", "/api/status", nil, &st); !st.Filtering.Updating {
				return st.Filtering.Suggest
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the lists are not applied")
		return nil
	}
	rec, _ := filtering.CatalogByID(filtering.RecommendedList)
	if got := suggested(); got != nil {
		t.Errorf("suggested although no server answers: %+v", got)
	}
	servers := e.cfg.Snapshot().DNS.Upstreams
	e.call("PUT", "/api/dns", map[string][]string{"upstreams": {answeringServer(t, "192.0.2.1")}}, nil)
	defer e.call("PUT", "/api/dns", map[string][]string{"upstreams": servers}, nil)
	got := suggested() // the servers are asked in the background
	for end := time.Now().Add(10 * time.Second); got == nil && time.Now().Before(end); got = suggested() {
		time.Sleep(20 * time.Millisecond)
	}
	if got == nil || got.URL != rec.URL || got.Name != rec.Name || got.ID != "" {
		t.Fatalf("ads get through and no list is suggested: %+v", got)
	}

	e.call("POST", "/api/protection", map[string]bool{"enabled": false}, nil)
	if got := suggested(); got != nil {
		t.Errorf("suggested while the protection is off: %+v", got)
	}
	e.call("POST", "/api/protection", map[string]bool{"enabled": true}, nil)

	before := e.cfg.Snapshot().Filtering
	e.call("PUT", "/api/filtering/rules", map[string][]string{"rules": {"||googlesyndication.com^", "||doubleclick.net^", "||criteo.net^"}}, nil)
	if got := suggested(); got != nil {
		t.Errorf("suggested although ads are blocked: %+v", got)
	}
	e.call("PUT", "/api/filtering/rules", map[string][]string{"rules": append([]string{}, before.CustomRules...)}, nil)

	// The list is there. The filter does not get to know this change, so nothing is downloaded.
	for _, on := range []bool{false, true} {
		if err := e.cfg.Update(func(c *config.Config) {
			c.Filtering.BlockLists = append(slices.Clone(before.BlockLists), config.BlockListConfig{ID: "rec", Name: "Renamed", URL: rec.URL, Type: "url", Enabled: on})
		}); err != nil {
			t.Fatal(err)
		}
		if got := suggested(); on && got != nil || !on && (got == nil || got.ID != "rec") {
			t.Errorf("list is there, turned on %v: %+v", on, got)
		}
	}
	if err := e.cfg.Update(func(c *config.Config) { c.Filtering.BlockLists = before.BlockLists }); err != nil {
		t.Fatal(err)
	}
}

func (e *env) check(domain, query string) (trace struct{ Action, Reason, Rule string }) {
	e.t.Helper()
	e.call("GET", "/api/filtering/check?domain="+domain+query, nil, &trace)
	return
}

func testRules(t *testing.T, e *env) {
	var res struct{ Unsupported []string }
	e.call("PUT", "/api/filtering/rules", map[string][]string{"rules": {"# my rules", "||blocked.example^", "@@||ok.blocked.example^", "example.org##.ad", "", ""}}, &res)
	if len(res.Unsupported) != 1 || res.Unsupported[0] != "example.org##.ad" {
		t.Errorf("unsupported: %q", res.Unsupported)
	}
	for domain, action := range map[string]string{"blocked.example": "block", "www.blocked.example": "block", "ok.blocked.example": "allow", "other.example": "pass"} {
		if got := e.check(domain, ""); got.Action != action {
			t.Errorf("%s: %s, want %s", domain, got.Action, action)
		}
	}

	// One click in the query log: a host name, the whole site and undo
	var quick struct{ Domain, Before string }
	e.call("POST", "/api/filtering/quick", map[string]interface{}{"domain": "cdn.shop.co.uk", "action": "block", "site": true}, &quick)
	if quick.Domain != "shop.co.uk" || quick.Before != "remove" || e.check("www.shop.co.uk", "").Action != "block" {
		t.Errorf("whole site: %+v", quick)
	}
	e.call("POST", "/api/filtering/quick", map[string]interface{}{"domain": "shop.co.uk", "action": "allow"}, &quick)
	if quick.Before != "block" {
		t.Errorf("rule before the exception: %q", quick.Before)
	}
	if got := e.check("www.shop.co.uk", ""); got.Action != "allow" {
		t.Errorf("allowing replaces the old rule: %+v", got)
	}
	e.call("POST", "/api/filtering/quick", map[string]interface{}{"domain": "shop.co.uk", "action": "remove"}, nil)
	if got := e.check("www.shop.co.uk", ""); got.Action != "pass" {
		t.Errorf("after undo: %+v", got)
	}
	e.refuse("POST", "/api/filtering/quick", map[string]string{"domain": "a b", "action": "block"}, 400, "")
	e.refuse("POST", "/api/filtering/quick", map[string]string{"domain": "a.example", "action": "explode"}, 400, "")

	// A pause switches the rules off, but not for ever
	e.call("POST", "/api/protection", map[string]int{"pause": 10}, nil)
	if got := e.check("blocked.example", ""); got.Action != "pass" {
		t.Errorf("while paused: %+v", got)
	}
	e.call("POST", "/api/protection", map[string]int{"pause": 0}, nil)
	if got := e.check("blocked.example", ""); got.Action != "block" {
		t.Errorf("after the pause: %+v", got)
	}
}

func testRewrites(t *testing.T, e *env) {
	var rw config.DNSRewrite
	e.call("POST", "/api/rewrites", map[string]string{"domain": "nas.home", "answer": "192.168.1.10"}, &rw)
	e.refuse("POST", "/api/rewrites", map[string]string{"domain": "nas.home", "answer": "192.168.1.10"}, 409, "")
	e.refuse("POST", "/api/rewrites", map[string]string{"domain": "bad domain", "answer": "192.168.1.10"}, 400, "domain")
	e.refuse("POST", "/api/rewrites", map[string]string{"domain": "tv.home", "answer": "not an address"}, 400, "answer")
	if got := e.check("nas.home", ""); got.Action != "rewrite" {
		t.Errorf("rewrite: %+v", got)
	}
	e.call("PUT", "/api/rewrites/"+rw.ID, map[string]interface{}{"domain": "nas.home", "answer": "192.168.1.11", "disabled": true}, nil)
	if got := e.check("nas.home", ""); got.Action != "pass" {
		t.Errorf("disabled rewrite: %+v", got)
	}
	e.call("DELETE", "/api/rewrites/"+rw.ID, nil, nil)
	e.refuse("DELETE", "/api/rewrites/"+rw.ID, nil, 404, "")
}

func testClients(t *testing.T, e *env) {
	child := map[string]interface{}{"name": "Телефон Ани", "ids": []string{"192.168.1.50", "192.168.1.50", "anna-phone"}, "use_global_config": false, "filtering_enabled": true,
		"use_global_blocked_services": false, "blocked_services": []string{"tiktok"}}
	var cl config.ClientConfig
	e.call("POST", "/api/clients", child, &cl)
	if len(cl.IDs) != 2 {
		t.Errorf("duplicate addresses are kept: %v", cl.IDs)
	}
	for client, action := range map[string]string{"192.168.1.50": "block", "anna-phone": "block", "192.168.1.51": "pass"} {
		if got := e.check("www.tiktok.com", "&client="+client); got.Action != action {
			t.Errorf("tiktok for %s: %+v", client, got)
		}
	}
	e.refuse("POST", "/api/clients", map[string]interface{}{"name": "телефон ани", "ids": []string{"10.0.0.1"}}, 400, "name")
	e.refuse("POST", "/api/clients", map[string]interface{}{"name": "Second", "ids": []string{"ANNA-PHONE"}}, 400, "ids")
	e.refuse("POST", "/api/clients", map[string]interface{}{"name": "Third", "ids": []string{}}, 400, "ids")
	e.refuse("POST", "/api/clients", map[string]interface{}{"name": "Fourth", "ids": []string{"10.0.0.4"}, "blocked_services": []string{"no-such-service"}}, 400, "")

	// The interface relies on lists being present
	m := new(dns.Msg)
	m.SetQuestion("sowa.lan.", dns.TypeA)
	if _, err := dns.Exchange(m, fmt.Sprintf("127.0.0.1:%d", e.cfg.Snapshot().DNS.Port)); err != nil {
		t.Fatal(err)
	}
	r := e.raw("GET", "/api/clients", nil, nil)
	if bytes.Contains(r.body, []byte(":null")) {
		t.Errorf("the answer contains null: %s", r.body)
	}
	var all struct {
		Configured []clientView
		Runtime    []runtimeView
	}
	if err := json.Unmarshal(r.body, &all); err != nil {
		t.Fatal(err)
	}
	if len(all.Configured) != 1 || all.Configured[0].Host != filtering.HostLabel("Телефон Ани")+".lan" {
		t.Errorf("name in the network: %+v", all.Configured)
	}
	if len(all.Runtime) != 1 || !all.Runtime[0].Own || all.Runtime[0].Hostname != devices.OwnName() {
		t.Errorf("this computer: %+v", all.Runtime)
	}
	e.call("DELETE", "/api/clients/"+cl.ID, nil, nil)
}

func testPause(t *testing.T, e *env) {
	pause := func(body map[string]interface{}) (cl config.ClientConfig) {
		t.Helper()
		e.call("POST", "/api/clients/pause", body, &cl)
		return cl
	}
	blocked := func() bool {
		t.Helper()
		got := e.check("example.com", "&client=192.0.2.50")
		return got.Action == "block" && got.Reason == "device"
	}
	// A device without an entry gets one
	cl := pause(map[string]interface{}{"ip": "192.0.2.50", "minutes": 30})
	if left := time.Until(time.Unix(cl.BlockedUntil, 0)); cl.Name != "192.0.2.50" || !cl.UseGlobalConfig || left < 29*time.Minute || left > 30*time.Minute || !blocked() {
		t.Errorf("paused: %+v", cl)
	}
	// Changing the settings of the device does not end the pause
	e.call("PUT", "/api/clients/"+cl.ID, map[string]interface{}{"name": "Phone", "ids": cl.IDs, "use_global_config": true, "use_global_blocked_services": true}, nil)
	if !blocked() {
		t.Error("the pause was lost")
	}
	if again := pause(map[string]interface{}{"ip": "192.0.2.50", "minutes": -1}); again.ID != cl.ID || again.Name != "Phone" || again.BlockedUntil != -1 || !blocked() {
		t.Errorf("paused without a limit: %+v", again)
	}
	if on := pause(map[string]interface{}{"id": cl.ID, "minutes": 0}); on.BlockedUntil != 0 || blocked() {
		t.Errorf("turned on: %+v", on)
	}
	// Names are unique
	e.call("PUT", "/api/clients/"+cl.ID, map[string]interface{}{"name": "192.0.2.51", "ids": cl.IDs, "use_global_config": true, "use_global_blocked_services": true}, nil)
	other := pause(map[string]interface{}{"ip": "192.0.2.51", "minutes": 5})
	if other.Name != "192.0.2.51 (2)" || len(e.cfg.Snapshot().Clients) != 2 {
		t.Errorf("second device: %+v", other)
	}
	e.refuse("POST", "/api/clients/pause", map[string]interface{}{"ip": "192.0.2.50", "minutes": 7*24*60 + 1}, 400, "")
	e.refuse("POST", "/api/clients/pause", map[string]interface{}{"ip": "nonsense", "minutes": 5}, 400, "")
	e.refuse("POST", "/api/clients/pause", map[string]interface{}{"id": "unknown", "minutes": 5}, 404, "")
	e.call("DELETE", "/api/clients/"+cl.ID, nil, nil)
	e.call("DELETE", "/api/clients/"+other.ID, nil, nil)
}

// This computer is not part of the network 203.0.113.0/24
func testDHCP(t *testing.T, e *env) {
	conf := map[string]interface{}{"gateway_ip": " 203.0.113.1", "subnet_mask": "255.255.255.0", "range_start": "203.0.113.100", "range_end": "203.0.113.200", "lease_duration": 3600}
	e.refuse("POST", "/api/dhcp/check", conf, 400, "")
	conf["enabled"] = true
	e.refuse("PUT", "/api/dhcp", conf, 400, "")
	if d := e.cfg.Snapshot().DHCP; d.Enabled || d.GatewayIP != "203.0.113.1" || d.RangeEnd != "203.0.113.200" {
		t.Errorf("after a failed start: %+v", d)
	}
	conf["range_end"] = "203.0.113.50"
	e.refuse("PUT", "/api/dhcp", conf, 400, "range_end")
	e.refuse("POST", "/api/dhcp/check", conf, 400, "range_end")

	e.call("POST", "/api/dhcp/static", map[string]string{"mac": "AA-BB-CC-00-11-22", "ip": "203.0.113.7", "hostname": "nas"}, nil)
	e.refuse("POST", "/api/dhcp/static", map[string]string{"mac": "AA:BB:CC:00:11:23", "ip": "203.0.113.7"}, 400, "ip")
	e.refuse("POST", "/api/dhcp/static", map[string]string{"mac": "AA:BB:CC:00:11:23", "ip": "10.0.0.7"}, 400, "ip")
	e.refuse("POST", "/api/dhcp/static", map[string]string{"mac": "AA:BB:CC:00:11:23", "ip": "203.0.113.8", "hostname": "not a name"}, 400, "hostname")
	var view struct{ Leases []dhcp.Lease }
	e.call("GET", "/api/dhcp", nil, &view)
	if len(view.Leases) != 1 || view.Leases[0].MAC != "aa:bb:cc:00:11:22" || !view.Leases[0].Static {
		t.Errorf("leases: %+v", view.Leases)
	}
	e.call("DELETE", "/api/dhcp/static?mac=aa:bb:cc:00:11:22", nil, nil)
	e.refuse("DELETE", "/api/dhcp/static?mac=aa:bb:cc:00:11:22", nil, 404, "")
}

func testFamily(t *testing.T, e *env) {
	var before struct {
		Settings   config.ParentalConfig
		Categories []categoryInfo
	}
	e.call("GET", "/api/parental", nil, &before)
	if len(before.Settings.Schedule) != 7 || len(before.Categories) != 9 {
		t.Fatalf("parental: %d days, %d categories", len(before.Settings.Schedule), len(before.Categories))
	}
	// Changing one switch keeps everything else
	var after config.ParentalConfig
	e.call("PUT", "/api/parental", map[string]bool{"enabled": true}, &after)
	if !after.Enabled || !after.BlockAdult || after.Schedule[5] != before.Settings.Schedule[5] {
		t.Errorf("after switching on: %+v", after)
	}
	if got := e.check("www.pornhub.com", ""); got.Action != "block" || got.Reason != "parental" {
		t.Errorf("adult site: %+v", got)
	}
	week := make([]config.DaySchedule, 7)
	week[2] = config.DaySchedule{Enabled: true, From: "25:00", To: "21:00"}
	e.refuse("PUT", "/api/parental", map[string]interface{}{"schedule": week}, 400, "schedule")
	e.call("PUT", "/api/parental", map[string]bool{"enabled": false}, nil)

	e.call("PUT", "/api/safesearch", map[string]bool{"enabled": true, "google": true}, nil)
	if got := e.check("www.google.com", ""); got.Action != "safesearch" {
		t.Errorf("safe search: %+v", got)
	}

	var services struct {
		Services []serviceView
		Blocked  []string
	}
	e.call("PUT", "/api/services", map[string][]string{"blocked": {"youtube", "youtube"}}, nil)
	e.call("GET", "/api/services", nil, &services)
	if len(services.Services) < 100 || len(services.Blocked) != 1 {
		t.Errorf("services: %d, blocked %v", len(services.Services), services.Blocked)
	}
	e.refuse("PUT", "/api/services", map[string][]string{"blocked": {"nothing"}}, 400, "")
	e.refuse("PUT", "/api/services", map[string][]string{"block": {"nothing"}}, 400, "")
	e.call("PUT", "/api/services", map[string][]string{"block": {"tiktok", "youtube"}}, &services)
	if !slices.Equal(services.Blocked, []string{"youtube", "tiktok"}) {
		t.Errorf("after blocking one more service: %v", services.Blocked)
	}
	e.call("PUT", "/api/services", map[string][]string{"allow": {"youtube"}}, &services)
	if !slices.Equal(services.Blocked, []string{"tiktok"}) {
		t.Errorf("after allowing a service: %v", services.Blocked)
	}
	e.call("PUT", "/api/services", map[string][]string{"blocked": {}}, nil)
}

// Quick clicks on several switches must not undo each other
func testTogether(t *testing.T, e *env) {
	keys := []string{"block_adult", "block_gambling", "block_dating", "block_drugs", "block_violence", "block_social_media", "block_gaming", "block_video"}
	for _, value := range []bool{false, true} {
		var wg sync.WaitGroup
		for _, key := range keys {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if r := e.raw("PUT", "/api/parental", map[string]bool{key: value}, nil); r.status != http.StatusOK {
					t.Errorf("%s: status %d", key, r.status)
				}
			}()
		}
		wg.Wait()
		var now struct{ Settings map[string]interface{} }
		e.call("GET", "/api/parental", nil, &now)
		for _, key := range keys {
			if now.Settings[key] != value {
				t.Errorf("%s: %v, want %v", key, now.Settings[key], value)
			}
		}
	}
}

func testDNS(t *testing.T, e *env) {
	old := e.cfg.Snapshot().DNS.Port
	busy := freePort(t)
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", busy))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	e.refuse("PUT", "/api/dns", map[string]int{"port": busy}, 400, "port")
	if got := e.cfg.Snapshot().DNS.Port; got != old || !e.dns.IsRunning() {
		t.Errorf("after a failed change: port %d (was %d), running %v", got, old, e.dns.IsRunning())
	}

	next := freePort(t)
	e.call("PUT", "/api/dns", map[string]interface{}{"port": next, "upstreams": []string{" 9.9.9.9 ", "", "9.9.9.9", "# comment"}}, nil)
	if d := e.cfg.Snapshot().DNS; d.Port != next || len(d.Upstreams) != 1 || d.Upstreams[0] != "9.9.9.9" || !e.dns.IsRunning() {
		t.Errorf("after the change: %d %q", d.Port, d.Upstreams)
	}
	e.refuse("PUT", "/api/dns", map[string][]string{"upstreams": {}}, 400, "upstreams")
	e.refuse("PUT", "/api/dns", map[string][]string{"upstreams": {"dns.google"}}, 400, "upstreams")
	e.refuse("PUT", "/api/dns", map[string]bool{"doh_enabled": true}, 400, "doh_cert")

	e.call("PUT", "/api/dns", map[string]interface{}{"local_router": "192.0.2.1", "rebinding_protection": true,
		"domain_servers": []config.DomainServer{{Domains: []string{"Corp.Example."}, Upstreams: []string{"192.0.2.53"}}}}, nil)
	if d := e.cfg.Snapshot().DNS; len(d.DomainServers) != 1 || d.DomainServers[0].Domains[0] != "corp.example" || d.LocalRouter != "192.0.2.1" || !d.RebindingProtection || !d.LocalNames {
		t.Errorf("domain servers: %+v", d)
	}
	e.refuse("PUT", "/api/dns", map[string]string{"local_router": "router"}, 400, "local_router")
	e.refuse("PUT", "/api/dns", map[string]interface{}{"domain_servers": []config.DomainServer{{Domains: []string{"not a domain"}, Upstreams: []string{"192.0.2.53"}}}}, 400, "domain_servers")
	e.refuse("PUT", "/api/dns", map[string]interface{}{"domain_servers": []config.DomainServer{{Domains: []string{"corp.example"}}}}, 400, "domain_servers")
	e.call("PUT", "/api/dns", map[string]interface{}{"local_router": "", "domain_servers": []config.DomainServer{}}, nil)

	e.refuse("PUT", "/api/access", map[string][]string{"allowed_clients": {"AA:BB:CC:DD:EE:FF"}}, 400, "allowed_clients")
	e.refuse("PUT", "/api/access", map[string][]string{"blocked_hosts": {"not a domain"}}, 400, "blocked_hosts")
	e.call("PUT", "/api/access", map[string][]string{"disallowed_clients": {"192.168.1.66", "10.0.0.0/8"}}, nil)

	e.refuse("PUT", "/api/settings", map[string]interface{}{"querylog": map[string]int{"max_entries": 5}}, 400, "max_entries")
	e.refuse("PUT", "/api/settings/web", map[string]int{"port": 70000}, 400, "port")
	e.refuse("POST", "/api/dhcp/static", map[string]string{"mac": "nonsense", "ip": "192.168.1.5"}, 400, "mac")
	e.refuse("GET", "/api/tools/whois?domain=com", nil, 400, "")
}

func testBackup(t *testing.T, e *env) {
	e.call("PUT", "/api/filtering/rules", map[string][]string{"rules": {"||backup.example^"}}, nil)
	r := e.raw("GET", "/api/config/backup", nil, nil)
	if r.status != http.StatusOK || !strings.Contains(r.header.Get("Content-Disposition"), "sowa-backup-") {
		t.Fatalf("backup: %d %s", r.status, r.header)
	}
	hash := e.cfg.Snapshot().Auth.PasswordHash
	if hash == "" || bytes.Contains(r.body, []byte(hash)) {
		t.Error("the backup contains the password")
	}
	e.refuse("PUT", "/api/filtering/rules", map[string][]string{"rules": {"/" + strings.Repeat("ab|", 2000) + "c/"}}, 400, "")
	e.call("PUT", "/api/filtering/rules", map[string][]string{"rules": {}}, nil)
	var res struct{ Warnings []string }
	e.call("POST", "/api/config/restore", string(r.body), &res)
	snap := e.cfg.Snapshot()
	if len(res.Warnings) != 0 || len(snap.Filtering.CustomRules) != 1 || snap.Auth.PasswordHash != hash {
		t.Errorf("after restoring: warnings %q, rules %q", res.Warnings, snap.Filtering.CustomRules)
	}
	for _, bad := range []string{"no JSON", "{}", `{"dns":{},"filtering":7}`, `{"dns":{"upstreams":["x y"]},"filtering":{}}`} {
		if r := e.raw("POST", "/api/config/restore", bad, nil); r.status != http.StatusBadRequest {
			t.Errorf("restoring %q: %d", bad, r.status)
		}
	}
	if got := e.cfg.Snapshot().Filtering.CustomRules; len(got) != 1 {
		t.Errorf("a rejected backup changed the rules: %q", got)
	}
}

// Presets are applied to a configuration only: with a running server they
// would download the lists
func testPresets(t *testing.T, e *env) {
	e.refuse("POST", "/api/setup/preset", map[string]string{"level": "unknown"}, 400, "")
	for level, want := range map[string]struct{ content, family bool }{"basic": {false, false}, "strict": {true, false}, "family": {true, true}} {
		c := config.DefaultConfig()
		own := config.BlockListConfig{ID: "own", URL: "https://example.com/own.txt", Category: "content"}
		c.Filtering.BlockLists = append(c.Filtering.BlockLists, own)
		for i := 0; i < 2; i++ { // choosing twice must not add the community list twice
			if err := applyPreset(c, presetRequest{Level: level, Community: true}); err != nil {
				t.Fatal(err)
			}
		}
		f, community := c.Filtering, 0
		for _, l := range f.BlockLists {
			switch {
			case l.Default && l.Enabled != (want.content || l.Category != "content"):
				t.Errorf("%s: %s enabled=%v", level, l.Name, l.Enabled)
			case l.ID == "own" && l.Enabled:
				t.Errorf("%s: the list of the user was changed", level)
			case strings.Contains(l.Name, "AdGuard"):
				community++
			}
		}
		if community != 1 || f.SafeSearch.Enabled != want.content || f.SafeSearch.YouTube != want.family || f.Parental.Enabled != want.family || !f.SafeBrowsing {
			t.Errorf("%s: community %d, safe search %+v, family %v", level, community, f.SafeSearch, f.Parental.Enabled)
		}
	}
}

func TestCSVCell(t *testing.T) {
	for in, want := range map[string]string{"example.com": "example.com", "": "", "=cmd|' /C calc'!A0": "'=cmd|' /C calc'!A0", "+1": "'+1", "-1": "'-1", "@SUM(1)": "'@SUM(1)"} {
		if got := csvCell(in); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUpdateCheck(t *testing.T) {
	cfg, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	answers := make(chan string, 3)
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if tag := <-answers; tag != "" {
			fmt.Fprintf(w, `{"tag_name": %q, "html_url": "https://github.com/ClearNetSky/CNS-SOWA-SECURITY/releases/tag/%s"}`, tag, tag)
		} else {
			http.Error(w, "out of order", http.StatusBadGateway)
		}
	}))
	defer github.Close()
	s := New(Deps{Config: cfg})
	s.updates.url = github.URL

	// The dashboard does not wait, and several windows ask only once
	if a, b := s.newVersion(), s.newVersion(); a != "" || b != "" {
		t.Errorf("new version before the first answer: %q, %q", a, b)
	}
	answers <- "v99.1"
	for end := time.Now().Add(5 * time.Second); s.newVersion() == "" && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if v := s.newVersion(); v != "99.1" || asked.Load() != 1 {
		t.Errorf("new version %q after %d requests", v, asked.Load())
	}

	check := func(ctx context.Context, query string) (info updateInfo) {
		t.Helper()
		w := httptest.NewRecorder()
		s.updateCheck(w, httptest.NewRequestWithContext(ctx, "GET", "/api/system/update"+query, nil))
		if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil {
			t.Fatal(err)
		}
		return info
	}
	if info := check(t.Context(), ""); !info.Available || asked.Load() != 1 {
		t.Errorf("the answer was not kept: %+v", info)
	}
	// Leaving the page must not be remembered as an error
	left, leave := context.WithCancel(t.Context())
	leave()
	answers <- "v99.2"
	if info := check(left, "?force=1"); info.Error != "" || info.Latest != "99.2" || info.URL == "" {
		t.Errorf("after leaving the page: %+v", info)
	}
	// Without an answer the version found before is still new
	answers <- ""
	if info := check(t.Context(), "?force=1"); info.Error == "" || !info.Available || info.Latest != "99.2" {
		t.Errorf("after an error: %+v", info)
	}
	if v := s.newVersion(); v != "99.2" || asked.Load() != 3 {
		t.Errorf("after an error: version %q, %d requests", v, asked.Load())
	}
}

func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"2.0.1", "2.0.0", true}, {"2.0.0", "2.0.0", false}, {"1.9.9", "2.0.0", false}, {"2.10.0", "2.9.0", true},
		{"v2.1", "2.0.9", true}, {"2.0.0-beta", "2.0.0", false}, {"nonsense", "2.0.0", false},
	} {
		if got := newerVersion(c.a, c.b); got != c.want {
			t.Errorf("newerVersion(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
