package filtering

import (
	"fmt"
	"math/rand"
	"net/netip"
	"regexp/syntax"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildSet(t *testing.T, opts ParseOptions, text string) *RuleSet {
	t.Helper()
	b := NewBuilder(opts)
	b.AddText([]byte(text), 0)
	return b.RuleSet()
}

func TestRuleMatching(t *testing.T) {
	rs := buildSet(t, ParseOptions{}, `
! comment
# another comment
[Adblock Plus 2.0]
||example.com^
plain-domain.org
0.0.0.0 hosts-entry.net
127.0.0.1 localhost
0.0.0.0 multi1.net multi2.net # trailing comment
*.pocketnet.app
smaxim.com.*
sendgrid.*
*.rakuten.*
twitter.yandex.*
||fxhpaoxqyajvmdg.
|exact-only.com^
||ads*.wild.com^
/^ad[0-9]+\.regex\.net$/
@@||good.example.com^
||important.org^$important
@@||important.org^
@@||vip.org^$important
||vip.org^$important
||bad.com^
||bad.com^$badfilter
||client-only.com^$client=1.2.3.4
example.com##.banner
||trailing.com^|
inline.com # comment
.dot-prefix.com^
com
||with-path.com/ads
Trailing-Dot.COM.
||пример.рф^
`)

	cases := []struct {
		domain  string
		blocked bool
		allowed bool
	}{
		{"example.com", true, false},
		{"ads.example.com", true, false},
		{"notexample.com", false, false},
		{"good.example.com", false, true},
		{"x.good.example.com", false, true},
		{"plain-domain.org", true, false},
		{"sub.plain-domain.org", true, false},
		{"hosts-entry.net", true, false},
		{"localhost", false, false},
		{"multi1.net", true, false},
		{"multi2.net", true, false},
		{"pocketnet.app", true, false},
		{"api.pocketnet.app", true, false},
		{"smaxim.com.ru", true, false},
		{"cdn.smaxim.com.ua", true, false},
		{"smaxim.com", false, false},
		{"sendgrid.com", true, false},
		{"u1.sendgrid.net", true, false},
		{"mysendgrid.com", false, false},
		{"rakuten.co.jp", true, false},
		{"www.rakuten.com", true, false},
		{"twitter.yandex.ru", true, false},
		{"yandex.ru", false, false},
		{"fxhpaoxqyajvmdg.com", true, false},
		{"exact-only.com", true, false},
		{"sub.exact-only.com", false, false},
		{"ads1.wild.com", true, false},
		{"x.ads-banner.wild.com", true, false},
		{"wild.com", false, false},
		{"ad12.regex.net", true, false},
		{"ads.regex.net", false, false},
		{"important.org", true, false},
		{"vip.org", false, true},
		{"bad.com", false, false},
		{"client-only.com", false, false},
		{"trailing.com", true, false},
		{"inline.com", true, false},
		{"dot-prefix.com", true, false},
		{"com", false, false},
		{"with-path.com", false, false},
		{"trailing-dot.com", true, false},
		{"xn--e1afmkfd.xn--p1ai", true, false},
	}
	for _, c := range cases {
		m, blocked, allowed := rs.Check(c.domain)
		if blocked != c.blocked || allowed != c.allowed {
			t.Errorf("%s: blocked=%v allowed=%v (rule %q), want blocked=%v allowed=%v",
				c.domain, blocked, allowed, m.Rule, c.blocked, c.allowed)
		}
	}
}

func TestCustomRules(t *testing.T) {
	rs := buildSet(t, ParseOptions{Custom: true}, `
https://www.youtube.com/watch?v=123
example.org:443
192.168.1.10 nas.home
0.0.0.0 tracker.io
@@||allowed.youtube.com^
`)
	for _, d := range []string{"www.youtube.com", "youtube.com", "m.youtube.com", "example.org", "tracker.io"} {
		if _, blocked, _ := rs.Check(d); !blocked {
			t.Errorf("%s should be blocked", d)
		}
	}
	if _, _, allowed := rs.Check("allowed.youtube.com"); !allowed {
		t.Errorf("allowed.youtube.com should be allowed")
	}
	ips, ok := rs.HostsIPs("nas.home")
	if !ok || len(ips) != 1 || ips[0].String() != "192.168.1.10" {
		t.Errorf("nas.home hosts mapping = %v %v", ips, ok)
	}
	if _, blocked, _ := rs.Check("nas.home"); blocked {
		t.Errorf("hosts mapping must not block")
	}
}

func TestAllowAll(t *testing.T) {
	rs := buildSet(t, ParseOptions{AllowAll: true}, "||safe.com^\n0.0.0.0 also-safe.net\nplain.org\n")
	for _, d := range []string{"safe.com", "a.safe.com", "also-safe.net", "plain.org"} {
		if _, blocked, allowed := rs.Check(d); !allowed || blocked {
			t.Errorf("%s should be allowed (blocked=%v allowed=%v)", d, blocked, allowed)
		}
	}
}

func TestListGroupPrecedence(t *testing.T) {
	a := &compiledList{src: ListSource{ID: "a"}, rs: buildSet(t, ParseOptions{}, "||ads.com^\n||strong.com^$important\n")}
	b := &compiledList{src: ListSource{ID: "b"}, rs: buildSet(t, ParseOptions{}, "@@||ok.ads.com^\n@@||strong.com^\n")}
	check := func(g listGroup, name string) (Match, *compiledList, bool, bool) {
		q := nameQuery(name, nil)
		return g.check(&q)
	}
	g := newListGroup([]*compiledList{a, b})
	if _, l, blocked, _ := check(g, "x.ads.com"); !blocked || l.src.ID != "a" {
		t.Errorf("x.ads.com should be blocked by list a")
	}
	if _, l, _, allowed := check(g, "ok.ads.com"); !allowed || l.src.ID != "b" {
		t.Errorf("ok.ads.com should be allowed by list b (cross-list exception)")
	}
	if _, _, blocked, _ := check(g, "strong.com"); !blocked {
		t.Errorf("$important must beat @@ from another list")
	}
	if _, _, blocked, allowed := check(newListGroup(nil), "x.com"); blocked || allowed {
		t.Errorf("empty group must not decide")
	}
}

func TestWildcardMatch(t *testing.T) {
	cases := []struct {
		p, s string
		want bool
	}{
		{"a*c", "abc", true},
		{"a*c", "ac", true},
		{"a*c", "abd", false},
		{"*.com", "x.com", true},
		{"*", "", true},
		{"ads*.x.com", "ads.x.com", true},
		{"ads*.x.com", "adsx.y.com", false},
	}
	for _, c := range cases {
		if got := wildcardMatch(c.p, c.s); got != c.want {
			t.Errorf("wildcardMatch(%q,%q)=%v want %v", c.p, c.s, got, c.want)
		}
	}
}

func TestNormalizeQueryDomain(t *testing.T) {
	cases := map[string]string{
		"Example.COM.":                  "example.com",
		"https://www.Example.com/path":  "www.example.com",
		"example.com:8080":              "example.com",
		"пример.рф":                     "xn--e1afmkfd.xn--p1ai",
		"  spaced.org  ":                "spaced.org",
		"example.com/path?q=1":          "example.com",
		"http://[2001:db8::1]:80/index": "2001:db8::1",
	}
	for in, want := range cases {
		if got := NormalizeQueryDomain(in); got != want {
			t.Errorf("NormalizeQueryDomain(%q)=%q want %q", in, got, want)
		}
	}
}

func BenchmarkCheck(b *testing.B) {
	bl := NewBuilder(ParseOptions{})
	for i := 0; i < 200000; i++ {
		bl.AddLine("||domain"+itoa(i)+".example.com^", 0)
	}
	bl.AddLine("||ads*.tracker.net^", 0)
	rs := bl.RuleSet()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs.Check("cdn.static.notblocked.example.org")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	n := len(buf)
	for i > 0 {
		n--
		buf[n] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[n:])
}

func TestUnsupportedLines(t *testing.T) {
	for line, valid := range map[string]bool{
		"": true, "! comment": true, "# comment": true, "[Adblock Plus]": true, "||a.com^": true, "/ads[0-9]+/": true, "||a.com^$dnsrewrite=NXDOMAIN;;": true,
		"||a.com^$dnsrewrite=NOERROR": true, "||a.com^$dnsrewrite=NOERROR;;": true, "||a.com^$all": true, "||a.com^$doc,important": true,
		"a.com##.banner": false, "/ads[/": false, "||a.com^$client=1.2.3.4": false, "||a.com^$dnsrewrite=1.2.3.4": false, "two words": false, "com": false, "//": false,
		"||a.com^$dnsrewrite=ad-block.dns.adguard.com": true, "||a.com^$dnsrewrite=NOERROR;CNAME;ad-block.dns.adguard.com": true,
		"||a.com^$dnsrewrite=0.0.0.0": true, "||a.com^$dnsrewrite=NOERROR;AAAA;::": true, "||a.com^$dnsrewrite=example.org": false,
		"||a.com^$dnsrewrite=NOERROR;AAAA;": false, "||a.com^$dnsrewrite=": false,
		"||a.com^$dnsrewrite=NOERROR;A;1.2.3.4": false, "@@||a.com^$document": false, "||a.com^$third-party": false, "/^https?:\\/\\/ads/": false,
		"203.0.113.7": true, "||203.0.113.0/24^": true, "http://203.0.113.7:8080/x": true, "2001:db8::7": true, "192.168.1.5": true, "0.0.0.0": false, "0.0.0.0/0": false, "1.0.0.0/4": false,
	} {
		if ok := ValidRule(line); ok != valid {
			t.Errorf("%q: valid=%v, want %v", line, ok, valid)
		}
	}
}

func TestImportantRules(t *testing.T) {
	// Slow kinds of rules are looked at last, but their priority counts
	rs := buildSet(t, ParseOptions{}, `
||ads1.example.com^
||ads*.example.com^$important
/^banner[0-9]+\.example\.com$/$important
||banner1.example.com^
@@||example.com^
`)
	for name, want := range map[string]string{
		"ads1.example.com":    "||ads*.example.com^$important",
		"banner1.example.com": `/^banner[0-9]+\.example\.com$/$important`,
		"www.example.com":     "@@||example.com^",
	} {
		if m, _, _ := rs.Check(name); m.Rule != want {
			t.Errorf("%s: %q, want %q", name, m.Rule, want)
		}
	}
}

func TestExactRules(t *testing.T) {
	rs := buildSet(t, ParseOptions{}, `
://start.example.com^
://cdn*.example.net^
0.0.0.0 printer
@@|ok.start.example.com^
`)
	for name, want := range map[string]bool{
		"start.example.com": true, "a.start.example.com": false,
		"cdn7.example.net": true, "a.cdn7.example.net": false,
		"printer": true, "example.printer": false,
	} {
		if _, blocked, _ := rs.Check(name); blocked != want {
			t.Errorf("%s: blocked=%v", name, blocked)
		}
	}
	if m, _, allowed := rs.Check("ok.start.example.com"); !allowed || m.Rule != "@@|ok.start.example.com^" {
		t.Errorf("exception: %+v", m)
	}

	// "www" stands for the site, but an exception must not cover its trackers
	custom := buildSet(t, ParseOptions{Custom: true}, "www.shop.com\n@@www.news.com\n")
	for name, want := range map[string][2]bool{
		"shop.com": {true, false}, "ads.shop.com": {true, false},
		"news.com": {false, true}, "www.news.com": {false, true}, "a.www.news.com": {false, true}, "ads.news.com": {false, false},
	} {
		if _, blocked, allowed := custom.Check(name); [2]bool{blocked, allowed} != want {
			t.Errorf("%s: blocked=%v allowed=%v", name, blocked, allowed)
		}
	}
}

func TestPiecesOfNames(t *testing.T) {
	rs := buildSet(t, ParseOptions{}, `
-ads1.
-banner-
*outlet.
.adserv.
-track.com^
||*robux*.blogspot.com^
||githu.com^$denyallow=you-meant-github.com
||steamcommin*$denyallow=fake-steamcommunity.com|good.example
*$denyallow=com|net
-a.
`)
	for name, want := range map[string]bool{
		"x-ads1.example.com": true, "ads1.example.com": false, "x-ads12.example.com": false,
		"my-banner-server.net": true, "banner-server.net": false,
		"cheapoutlet.co.uk": true, "outlet.com": true, "outlets.com": false,
		"a.adserv.example.com": true, "adserv.example.com": false,
		"my-track.com": true, "a.my-track.com": true, "my-track.com.example.org": false,
		"free-robux-2.blogspot.com": true, "a.robux.blogspot.com": true, "blogspot.com": false, "robux.example.com": false,
		"githu.com": true, "www.githu.com": true, "github.com": false,
		"steamcomminuty.ru": true, "login.steamcommin.com": true, "steamcommin.good.example": false, "steamcommunity.com": false,
		"example.org": false, "x-a.example.com": false,
	} {
		if m, blocked, _ := rs.Check(name); blocked != want {
			t.Errorf("%s: blocked=%v %s", name, blocked, m.Rule)
		}
	}
}

func TestAddressRules(t *testing.T) {
	const list = `
||203.0.113.7^
198.51.100.0/24
@@||198.51.100.9^
/^45\.141\.59\.[12]?\d?\d$/
||45.142.*^
2001:db8:1::/48
||192.168.1.1^
127.0.0.1
0.0.0.0 0.0.0.0
/[0-9]{3}/
||1.*^
`
	check := func(rs *RuleSet, ip string) (Match, bool, bool) {
		q := ipQuery(netip.MustParseAddr(ip))
		return rs.check(&q)
	}
	rs := buildSet(t, ParseOptions{}, list)
	for ip, want := range map[string]string{
		"203.0.113.7":        "||203.0.113.7^",
		"::ffff:203.0.113.7": "||203.0.113.7^",
		"198.51.100.200":     "||198.51.100.0/24^",
		"198.51.100.9":       "@@||198.51.100.9^",
		"45.141.59.77":       `/^45\.141\.59\.[12]?\d?\d$/`,
		"45.142.1.1":         "||45.142.*^",
		"2001:db8:1::5":      "||2001:db8:1::/48^",
		// Lists have no say about home, and rules for names no say about addresses
		"192.168.1.1": "", "127.0.0.1": "", "0.0.0.0": "", "1.2.3.4": "", "151.101.1.1": "", "203.0.113.8": "", "2001:db8:2::5": "",
	} {
		if m, _, _ := check(rs, ip); m.Rule != want {
			t.Errorf("%s: %q, want %q", ip, m.Rule, want)
		}
	}
	// Rules about addresses do not touch names
	for _, name := range []string{"203.0.113.7", "113.7", "7", "x.203.0.113.7"} {
		if m, blocked, _ := rs.Check(name); blocked && m.Rule[0] != '/' {
			t.Errorf("%s is blocked by %s", name, m.Rule)
		}
	}
	// Users decide about their own network
	custom := buildSet(t, ParseOptions{Custom: true}, "192.168.1.1\n@@10.0.0.0/8\nhttps://203.0.113.9/login\n")
	if _, blocked, _ := check(custom, "192.168.1.1"); !blocked {
		t.Error("own rule for the router has no effect")
	}
	if _, _, allowed := check(custom, "10.1.2.3"); !allowed {
		t.Error("own exception for a network has no effect")
	}
	if _, blocked, _ := check(custom, "203.0.113.9"); !blocked {
		t.Error("the address of a page is not understood")
	}
}

func TestRequiredText(t *testing.T) {
	for expr, want := range map[string]string{
		`^ad[0-9]+\.example\.com$`: ".example.com",
		`^(.*[./])?discord[a-z]+$`: "discord",
		`(ads|banner)[0-9]`:        "",
		`x*`:                       "",
		`(track)+`:                 "track",
		`(?:abc){2,3}z`:            "abc",
		`(?:abc)?z`:                "z",
		`(?i)ADS\.`:                "ads.",
	} {
		tree, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if got := requiredText(tree); got != want {
			t.Errorf("%s: %q, want %q", expr, got, want)
		}
	}
	rs := buildSet(t, ParseOptions{Custom: true}, `/^ADS\d+\./`)
	if _, blocked, _ := rs.Check("ads12.example.com"); !blocked {
		t.Error("uppercase letters in an expression")
	}
}

// The compact table must find the same as a simple map
func TestNameTable(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for _, size := range []int{0, 1, 2, 3, 100, 5000} {
		want := map[string]int32{}
		var l nameList
		for i := 0; i < size; i++ {
			name, src := fmt.Sprintf("n%d.example.com", rnd.Intn(size)), int32(0)
			if size > 2 {
				src = int32(rnd.Intn(3))
			}
			l.add(name, src)
			if _, exists := want[name]; !exists {
				want[name] = src
			}
		}
		table := l.table()
		if table.count != len(want) {
			t.Errorf("%d names, want %d", table.count, len(want))
		}
		for i := 0; i < 2*size+1; i++ {
			name := fmt.Sprintf("n%d.example.com", i)
			src, ok := table.get(hashName(name))
			if wantSrc, wantOK := want[name]; ok != wantOK || src != wantSrc {
				t.Fatalf("size %d, %s: %d %v, want %d %v", size, name, src, ok, wantSrc, wantOK)
			}
		}
	}
}

// Lists come from the internet, so nothing in them may stop the program or
// keep it busy
func FuzzParseLine(f *testing.F) {
	for _, line := range []string{
		"||example.com^", "@@|example.com^$important", "0.0.0.0 a.com b.com # c", "/^ads[0-9]+\\./$important",
		"example.*", "||ads*.example.com^", "*.пример.рф", "https://a.com:80/x?y", "||a.com^$dnsrewrite=NXDOMAIN;;",
		"$", "@@", "||", "|", "/", "//", "^", "a$", "$badfilter", "1.2.3.4 host", ".", "*", "\xff\xfe", "a##b",
		"@@ # x", "://a.com^", "||1.2.3.0/24^", "[::1]", "::", "2001:db8::/32", "/^1\\.2\\.3\\./", "/(?i)A+/", "::1 a b", "1.2.3.4 #",
	} {
		f.Add(line, true)
		f.Add(line, false)
	}
	f.Fuzz(func(t *testing.T, line string, custom bool) {
		defer time.AfterFunc(2*time.Second, func() { panic("still busy with " + line) }).Stop()
		b := NewBuilder(ParseOptions{Custom: custom, AllowAll: !custom})
		b.AddText([]byte(line+"\n"+line+"$badfilter\n"), 0)
		b.AddText([]byte(line), 1)
		rs := b.RuleSet()
		for _, name := range []string{"www.example.com", "a", "", NormalizeQueryDomain(line)} {
			rs.Check(name)
			rs.HostsIPs(name)
		}
		for _, ip := range []string{"1.2.3.4", "2001:db8::1"} {
			q := ipQuery(netip.MustParseAddr(ip))
			rs.check(&q)
		}
	})
}

// The text of a list is large and must not stay in memory because of a rule
func TestListTextIsFreed(t *testing.T) {
	pad := "! " + strings.Repeat("x", 1000) + "\n"
	data := []byte(strings.Repeat(pad, 4000) + "/^ads[0-9]+\\.x\\.com$/\n||ads*.a.com^$denyallow=b.a.com\n||c.com^\n203.0.113.7\n@@-piece-\n")
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	b := NewBuilder(ParseOptions{})
	b.AddText(data, 0)
	rs := b.RuleSet()
	b = nil
	if after := heap(); after > before+1<<20 {
		t.Errorf("%d rules need %d KB", rs.Count(), (after-before)>>10)
	}
	runtime.KeepAlive(rs)
	runtime.KeepAlive(data)
}
