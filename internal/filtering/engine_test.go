package filtering

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/miekg/dns"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

// newTestEngine creates an engine with local file lists only (no network)
func newTestEngine(t *testing.T, mutate func(c *config.Config, dir string)) (*Engine, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	config.SetConfigDir(dir)
	cfg := config.DefaultConfig()
	cfg.Filtering.SafeBrowsing = false
	cfg.Filtering.BlockLists = []config.BlockListConfig{{
		ID: "blk", Name: "Test blocklist", Type: "file", Enabled: true,
		URL: writeFile(t, dir, "block.txt", "||ads.example.com^\n||tracker.net^\n@@||ok.tracker.net^\n"),
	}}
	cfg.Filtering.WhiteLists = []config.WhiteListConfig{{
		ID: "alw", Name: "Test allowlist", Type: "file", Enabled: true,
		URL: writeFile(t, dir, "allow.txt", "good.tracker.net\n"),
	}}
	if mutate != nil {
		mutate(cfg, dir)
	}
	e := New(cfg, dir, NewListStore(dir, http.DefaultClient))
	e.Start()
	t.Cleanup(e.Stop)
	return e, cfg
}

func check(e *Engine, domain string, p *Profile) Result {
	return e.Check(domain, dns.TypeA, p)
}

func TestEngineLists(t *testing.T) {
	e, _ := newTestEngine(t, func(c *config.Config, _ string) {
		c.Filtering.CustomRules = []string{"@@||ads.example.com^", "||custom-block.org^"}
	})
	cases := []struct {
		domain string
		action Action
		reason string
	}{
		{"tracker.net", ActionBlock, ReasonBlocklist},
		{"x.tracker.net", ActionBlock, ReasonBlocklist},
		{"ok.tracker.net", ActionAllow, ReasonListAllow},
		{"good.tracker.net", ActionAllow, ReasonAllowlist},
		{"ads.example.com", ActionAllow, ReasonCustomAllow},
		{"custom-block.org", ActionBlock, ReasonCustomBlock},
		{"neutral.org", ActionPass, ""},
	}
	for _, c := range cases {
		r := check(e, c.domain, nil)
		if r.Action != c.action || r.Reason != c.reason {
			t.Errorf("%s: action=%v reason=%q, want %v %q", c.domain, r.Action, r.Reason, c.action, c.reason)
		}
	}
	if r := check(e, "tracker.net", nil); r.ListName != "Test blocklist" || r.ListID != "blk" {
		t.Errorf("unexpected list attribution: %+v", r)
	}
	st := e.Status()
	if len(st.Lists) != 2 || st.TotalRules == 0 {
		t.Errorf("unexpected status: %+v", st)
	}
}

func TestBlocksAds(t *testing.T) {
	all := strings.Join(AdServers, "\n")
	half := strings.Join(AdServers[:len(AdServers)/2], "\n")
	few := strings.Join(AdServers[:len(AdServers)/2-1], "\n")
	// No internet at the moment: that is not what the question is about
	later := time.Now().Add(2 * time.Hour)
	day := config.DaySchedule{Enabled: true, From: later.Format("15:04"), To: later.Add(time.Minute).Format("15:04")}
	for name, c := range map[string]struct {
		list string
		rule []string
		want bool
	}{
		"other lists":     {"||tracker.net^\n", nil, false},
		"a few":           {few, nil, false},
		"half":            {half, nil, true},
		"whole networks":  {"||doubleclick.net^\n||googlesyndication.com^\n||outbrain.com^\n", nil, true},
		"one exception":   {all, []string{"@@||doubleclick.net^"}, true},
		"own rules":       {"", []string{"||doubleclick.net^", "||criteo.net^", "||yandex.ru^"}, true},
		"many exceptions": {all, []string{"@@||doubleclick.net^", "@@||criteo.net^", "@@||outbrain.com^", "@@||taboola.com^"}, false},
		"nothing at all":  {"", nil, false},
		"not a block":     {"@@||doubleclick.net^\n", nil, false},
		"hosts file":      {"0.0.0.0 " + strings.Join(AdServers, " "), nil, true},
		"block page list": {"||" + strings.Join(AdServers, "^$dnsrewrite=ad-block.dns.adguard.com\n||") + "^$dnsrewrite=ad-block.dns.adguard.com", nil, true},
	} {
		e, _ := newTestEngine(t, func(cfg *config.Config, dir string) {
			cfg.Filtering.BlockLists[0].URL = writeFile(t, dir, "ads.txt", c.list+"\n")
			cfg.Filtering.CustomRules = c.rule
			cfg.Filtering.Parental = config.ParentalConfig{Enabled: true, ScheduleEnabled: true, Schedule: slices.Repeat([]config.DaySchedule{day}, 7)}
		})
		if r := check(e, "neutral.org", nil); r.Reason != ReasonSchedule {
			t.Errorf("%s: the schedule should be active: %+v", name, r)
		}
		if got := e.BlocksAds(); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestEngineRewritesAndPause(t *testing.T) {
	e, cfg := newTestEngine(t, func(c *config.Config, _ string) {
		c.Filtering.DNSRewrites = []config.DNSRewrite{
			{ID: "1", Domain: "nas.home", Answer: "192.168.1.10"},
			{ID: "2", Domain: "*.lan", Answer: "10.0.0.1"},
			{ID: "3", Domain: "alias.home", Answer: "nas.home"},
			{ID: "4", Domain: "off.home", Answer: "1.1.1.1", Disabled: true},
		}
		c.Filtering.CustomRules = []string{"192.168.1.20 printer.home"}
	})
	if r := check(e, "nas.home", nil); r.Action != ActionRewrite || len(r.IPs) != 1 || r.IPs[0].String() != "192.168.1.10" {
		t.Errorf("nas.home: %+v", r)
	}
	if r := check(e, "pc.lan", nil); r.Action != ActionRewrite || r.IPs[0].String() != "10.0.0.1" {
		t.Errorf("pc.lan: %+v", r)
	}
	if r := check(e, "lan", nil); r.Action == ActionRewrite {
		t.Errorf("wildcard must not match the bare domain")
	}
	if r := check(e, "alias.home", nil); r.Action != ActionRewrite || r.CNAME != "nas.home" {
		t.Errorf("alias.home: %+v", r)
	}
	if r := check(e, "off.home", nil); r.Action == ActionRewrite {
		t.Errorf("disabled rewrite applied")
	}
	if r := check(e, "printer.home", nil); r.Action != ActionRewrite || r.IPs[0].String() != "192.168.1.20" {
		t.Errorf("printer.home: %+v", r)
	}

	// Pause protection: lists stop applying, rewrites keep working
	if err := cfg.Update(func(c *config.Config) {
		c.Filtering.PausedUntil = time.Now().Add(time.Hour).Unix()
	}); err != nil {
		t.Fatal(err)
	}
	e.ApplyConfig()
	if e.ProtectionEnabled() {
		t.Errorf("protection should be paused")
	}
	if r := check(e, "tracker.net", nil); r.Action != ActionPass {
		t.Errorf("paused: tracker.net %+v", r)
	}
	if r := check(e, "nas.home", nil); r.Action != ActionRewrite {
		t.Errorf("paused: rewrites must keep working")
	}
}

func TestDeviceWithoutInternet(t *testing.T) {
	now := time.Now().Unix()
	e, _ := newTestEngine(t, func(c *config.Config, _ string) {
		c.Filtering.Enabled = false // does not matter for this
		c.Filtering.CustomRules = []string{"@@||example.org^"}
		c.Filtering.DNSRewrites = []config.DNSRewrite{{ID: "1", Domain: "nas.home", Answer: "192.168.1.10"}}
		for ip, until := range map[string]int64{"192.168.1.50": -1, "192.168.1.51": now + 60, "192.168.1.52": now - 60, "192.168.1.53": 0} {
			c.Clients = append(c.Clients, config.ClientConfig{ID: ip, Name: ip, IDs: []string{ip}, UseGlobalConfig: true, BlockedUntil: until})
		}
	})
	for ip, off := range map[string]bool{"192.168.1.50": true, "192.168.1.51": true, "192.168.1.52": false, "192.168.1.53": false, "192.168.1.54": false} {
		p := e.Profile(netip.MustParseAddr(ip), "")
		r := check(e, "example.org", p)
		if r.Blocked() != off || (r.Reason == ReasonDevice) != off || r.Offline() != off {
			t.Errorf("%s: %+v, want offline %v", ip, r, off)
		}
		if r := check(e, "nas.home", p); r.Action != ActionRewrite {
			t.Errorf("%s cannot reach devices at home: %+v", ip, r)
		}
	}
}

func TestEngineServicesSafeSearchClients(t *testing.T) {
	e, _ := newTestEngine(t, func(c *config.Config, _ string) {
		c.Filtering.BlockedServices = []string{"tiktok"}
		c.Clients = []config.ClientConfig{
			{ID: "kid", Name: "Kid tablet", IDs: []string{"192.168.1.50"},
				FilteringEnabled: true, SafeSearch: true, UseGlobalBlockedServices: false,
				BlockedServices: []string{"youtube"}},
			{ID: "adult", Name: "Work laptop", IDs: []string{"10.0.0.0/8", "work-laptop"},
				FilteringEnabled: false, UseGlobalBlockedServices: true},
		}
	})

	g := e.Profile(netip.MustParseAddr("192.168.1.2"), "")
	if r := check(e, "www.tiktok.com", g); r.Action != ActionBlock || r.Service != "tiktok" {
		t.Errorf("global tiktok: %+v", r)
	}
	if r := check(e, "www.google.com", g); r.Action != ActionSafeSearch || r.CNAME != "forcesafesearch.google.com" {
		t.Errorf("global safe search: %+v", r)
	}

	kid := e.Profile(netip.MustParseAddr("192.168.1.50"), "")
	if kid.ClientName != "Kid tablet" {
		t.Fatalf("kid profile not matched: %+v", kid)
	}
	if r := check(e, "www.tiktok.com", kid); r.Action == ActionBlock {
		t.Errorf("kid uses own services (youtube only), tiktok blocked: %+v", r)
	}
	if r := check(e, "www.youtube.com", kid); r.Action != ActionBlock || r.Service != "youtube" {
		t.Errorf("kid youtube: %+v", r)
	}

	work := e.Profile(netip.MustParseAddr("10.1.2.3"), "")
	if work.ClientName != "Work laptop" {
		t.Fatalf("CIDR client not matched")
	}
	if r := check(e, "tracker.net", work); r.Action != ActionPass {
		t.Errorf("filtering disabled for client, got %+v", r)
	}
	if r := check(e, "www.tiktok.com", work); r.Action != ActionBlock {
		t.Errorf("work laptop follows global services: %+v", r)
	}
	if p := e.Profile(netip.Addr{}, "work-laptop"); p.ClientName != "Work laptop" {
		t.Errorf("ClientID lookup failed")
	}
	if n := e.ClientName(netip.MustParseAddr("192.168.1.50"), ""); n != "Kid tablet" {
		t.Errorf("ClientName = %q", n)
	}
}

func TestSchedule(t *testing.T) {
	p := config.ParentalConfig{ScheduleEnabled: true, Schedule: config.DefaultSchedule()}
	p.Schedule[2] = config.DaySchedule{Enabled: false}                            // Wednesday free
	p.Schedule[4] = config.DaySchedule{Enabled: true, From: "08:00", To: "01:00"} // Friday until after midnight
	p.Schedule[6] = config.DaySchedule{Enabled: true, From: "10:00", To: "00:00"} // Sunday until midnight
	ws := compileSchedule(p)
	at := func(day, hhmm string) time.Time {
		tm, err := time.ParseInLocation("2006-01-02 15:04", day+" "+hhmm, time.Local)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	// 2026-12-14 is a Monday
	cases := []struct {
		t       time.Time
		blocked bool
	}{
		{at("2026-12-14", "00:00"), true}, // the window of Sunday ends at midnight
		{at("2026-12-14", "06:59"), true},
		{at("2026-12-14", "07:00"), false},
		{at("2026-12-14", "20:59"), false},
		{at("2026-12-14", "21:00"), true},
		{at("2026-12-16", "03:00"), false}, // Wednesday unrestricted
		{at("2026-12-17", "03:00"), true},
		{at("2026-12-18", "00:30"), true}, // Friday 08:00–01:00 starts in the morning
		{at("2026-12-18", "08:00"), false},
		{at("2026-12-18", "23:59"), false},
		{at("2026-12-19", "00:59"), false}, // … and ends in the night to Saturday
		{at("2026-12-19", "01:00"), true},
		{at("2026-12-19", "07:30"), true}, // Saturday 08:00–23:00
		{at("2026-12-19", "22:59"), false},
		{at("2026-12-20", "09:59"), true}, // Sunday 10:00–00:00
		{at("2026-12-20", "23:59"), false},
	}
	for _, c := range cases {
		if got := ws.blockedAt(c.t); got != c.blocked {
			t.Errorf("%s: blocked=%v want %v", c.t.Format("Mon 15:04"), got, c.blocked)
		}
	}
}

func TestListStoreConditionalGet(t *testing.T) {
	var hits, notModified atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			notModified.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Write([]byte("||remote-ads.com^\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	store := NewListStore(dir, srv.Client())
	src := ListSource{ID: "r1", Name: "Remote", URL: srv.URL + "/list.txt"}
	data, changed, err := store.Fetch(context.Background(), src)
	if err != nil || !changed || string(data) != "||remote-ads.com^\n" {
		t.Fatalf("first fetch: %q %v %v", data, changed, err)
	}
	data, changed, err = store.Fetch(context.Background(), src)
	if err != nil || changed || len(data) == 0 {
		t.Fatalf("second fetch: %q %v %v", data, changed, err)
	}
	if notModified.Load() != 1 {
		t.Errorf("expected a conditional request, hits=%d", hits.Load())
	}
	if _, ok := store.Cached(src); !ok {
		t.Errorf("list not cached")
	}
	// metadata survives a restart
	store2 := NewListStore(dir, srv.Client())
	if m, ok := store2.Meta("r1"); !ok || m.ETag != `"v1"` {
		t.Errorf("meta not persisted: %+v", m)
	}

	// HTML pages are rejected
	html := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<!DOCTYPE html><html><body>Not found</body></html>"))
	}))
	defer html.Close()
	if _, _, err := store.Fetch(context.Background(), ListSource{ID: "h", URL: html.URL}); err == nil {
		t.Errorf("HTML must be rejected")
	}
}

func TestParentalBuiltin(t *testing.T) {
	cats := ParentalCategories()
	if len(cats) < 8 {
		t.Fatalf("expected parental categories, got %d", len(cats))
	}
	for _, c := range cats {
		rs, ids := compileCategoryBuiltin(c)
		if c.ID == "social" {
			if _, blocked, _ := rs.Check("www.instagram.com"); !blocked {
				t.Errorf("social category must block instagram")
			}
			if len(ids) == 0 {
				t.Errorf("social category has no services")
			}
		}
		if c.ID == "adult" {
			if _, blocked, _ := rs.Check("pornhub.com"); !blocked {
				t.Errorf("adult category must block pornhub.com")
			}
		}
	}
	if len(SafeBrowsingFeeds()) < 3 {
		t.Errorf("safe browsing feeds missing")
	}
	if len(Services()) < 100 {
		t.Errorf("services not loaded")
	}
	if _, ok := ServiceByID("youtube"); !ok {
		t.Errorf("youtube service missing")
	}
}

// neighbours knows one device by its hardware address
type neighbours struct{}

func (neighbours) MACForIP(net.IP) string      { return "" }
func (neighbours) HostnameForIP(net.IP) string { return "" }
func (neighbours) IPForMAC(mac string) net.IP {
	if mac == "aa:bb:cc:dd:ee:01" {
		return net.ParseIP("192.168.1.20")
	}
	return nil
}

// The name of a device leads to its address, however the device is recognised
func TestClientIPs(t *testing.T) {
	e, _ := newTestEngine(t, func(c *config.Config, _ string) {
		c.Clients = []config.ClientConfig{
			{ID: "a", Name: "Планшет", IDs: []string{"AA-BB-CC-DD-EE-01", "192.168.1.21"}, UseGlobalConfig: true},
			{ID: "b", Name: "TV", IDs: []string{"aa:bb:cc:dd:ee:02"}, UseGlobalConfig: true},
			{ID: "c", Name: "Guests", IDs: []string{"192.168.2.0/24"}, UseGlobalConfig: true},
		}
	})
	e.SetClientInfo(neighbours{})
	for host, want := range map[string]string{"xn--80akqjhw4b": "[192.168.1.21 192.168.1.20]", "XN--80AKQJHW4B": "[192.168.1.21 192.168.1.20]", "tv": "[]", "guests": "[]", "unknown": "[]"} {
		for range 2 { // asking must not change the list
			if got := fmt.Sprint(e.ClientIPs(host)); got != want {
				t.Errorf("%s: %s, want %s", host, got, want)
			}
		}
	}
}

func TestHostLabel(t *testing.T) {
	for name, want := range map[string]string{
		"Anna's PC":              "annas-pc",
		"  TV (living_room) 2 ":  "tv-living-room-2",
		"Планшет":                "xn--80akqjhw4b",
		"Маша PC":                "xn---pc-5cda4e5d",
		"📱 Phone":                "phone",
		"***":                    "",
		"192.168.1.77":           "",
		"fe80::1":                "",
		strings.Repeat("a-", 40): strings.TrimRight(strings.Repeat("a-", 40)[:63], "-"),
		strings.Repeat("длинное имя ", 9): "",
	} {
		if got := HostLabel(name); got != want {
			t.Errorf("%q becomes %q, want %q", name, got, want)
		}
	}
}
