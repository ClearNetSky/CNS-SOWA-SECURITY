package stats

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

func newCollector(t *testing.T, change func(*config.Config)) (*Collector, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	if change != nil {
		change(cfg)
	}
	return NewCollector(dir, cfg), dir
}

func entry(at time.Time, client, domain, status string) Entry {
	return Entry{Time: at, Client: client, Domain: domain, QType: "A", Status: status, ElapsedMs: 10}
}

func TestSummaryAndPreviousPeriod(t *testing.T) {
	c, _ := newCollector(t, func(c *config.Config) { c.Stats.RetentionDays = 30 })
	now := time.Now()
	// Statistics exist since 16 days: comparisons with the past are possible
	c.Record(entry(now.AddDate(0, 0, -16), "192.168.1.2", "old.example", StatusProcessed))
	// 8 to 13 days ago, inside of the previous week
	for d := 13; d >= 8; d-- {
		for range 10 {
			c.Record(entry(now.AddDate(0, 0, -d), "192.168.1.2", "a.example", StatusProcessed))
		}
	}
	// Yesterday, before the last 24 hours
	for range 5 {
		c.Record(entry(now.Add(-30*time.Hour), "192.168.1.2", "b.example", StatusBlocked))
	}
	for range 3 {
		c.Record(entry(now, "192.168.1.3", "c.example", StatusProcessed))
	}
	e := entry(now, "192.168.1.3", "ads.example", StatusBlocked)
	e.Reason = "blocklist"
	c.Record(e)

	day := c.computeSummary("24h", 10)
	if day.Total != 4 || day.Blocked != 1 || day.BlockedPercent != 25 || len(day.Series) != 24 {
		t.Errorf("24 hours: %+v", day)
	}
	if day.Series[23].Total != 4 || day.Series[23].Time != hourStart(now) {
		t.Errorf("last hour: %+v", day.Series[23])
	}
	if day.Previous == nil || day.Previous.Total != 5 || day.Previous.Blocked != 5 {
		t.Errorf("24 hours before: %+v", day.Previous)
	}
	week := c.computeSummary("7d", 10)
	if week.Total != 9 || len(week.Series) != 7 {
		t.Errorf("week: %+v", week)
	}
	if week.Previous == nil || week.Previous.Total != 60 {
		t.Errorf("week before: %+v", week.Previous)
	}
	if month := c.computeSummary("30d", 10); month.Total != 70 || month.Previous != nil {
		t.Errorf("month: %d, previous %+v", month.Total, month.Previous)
	}
	if top := week.TopDomains; len(top) != 3 || top[0].Name != "b.example" || top[0].Count != 5 {
		t.Errorf("top domains: %+v", top)
	}
	if week.TopClients[0].Name != "192.168.1.2" || len(week.Reasons) != 1 {
		t.Errorf("clients %+v, reasons %+v", week.TopClients, week.Reasons)
	}
}

func TestStatisticsSurviveRestart(t *testing.T) {
	c, dir := newCollector(t, nil)
	now := time.Now()
	c.Record(entry(now, "192.168.1.2", "a.example", StatusProcessed))
	e := entry(now, "10.0.0.1", "b.example", StatusProcessed)
	e.ClientID = "phone"
	c.Record(e)
	e.Client = "10.20.0.1" // the phone is in another network now
	c.Record(e)
	c.Stop()

	again := NewCollector(dir, config.DefaultConfig())
	if s := again.Summary("24h", 10); s.Total != 3 || len(s.TopClients) != 2 || s.TopClients[0] != (KV{"phone", 2}) {
		t.Errorf("after a restart: total %d, clients %+v", s.Total, s.TopClients)
	}
	if n := len(again.RuntimeClients()); n != 2 {
		t.Errorf("%d clients", n)
	}
	if p := again.QueryLog(Filter{}); len(p.Entries) != 3 || p.Entries[0].Domain != "b.example" {
		t.Errorf("query log: %+v", p)
	}
	if seen := again.LastSeen(map[string]bool{"192.168.1.2": true}); !seen.Equal(now.Round(0)) {
		t.Errorf("last seen %v, want %v", seen, now)
	}
	if again.LastSeen(map[string]bool{"192.168.1.99": true}) != (time.Time{}) {
		t.Error("an unknown address was seen")
	}
	again.Reset()
	if s := again.Summary("24h", 10); s.Total != 0 {
		t.Errorf("total after a reset: %d", s.Total)
	}
	if p := again.QueryLog(Filter{}); len(p.Entries) != 3 {
		t.Error("resetting the statistics must keep the query log")
	}
}

func TestDamagedFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "stats.json"), []byte(`{"version":2,"hours":[null,{"start":`), 0600)
	good := `{"id":7,"time":"2026-01-02T03:04:05Z","client":"1.2.3.4","domain":"a.example","qtype":"A","status":"processed"}`
	os.WriteFile(filepath.Join(dir, "querylog.jsonl"), []byte(good+"\n"+good[:40]), 0600)
	c := NewCollector(dir, config.DefaultConfig())
	if p := c.QueryLog(Filter{}); len(p.Entries) != 1 {
		t.Fatalf("query log: %+v", p)
	}
	c.Record(entry(time.Now(), "1.2.3.4", "b.example", StatusProcessed))
	c.Stop()
	data, _ := os.ReadFile(filepath.Join(dir, "querylog.jsonl"))
	if n := strings.Count(string(data), "\n"); n != 2 || !strings.Contains(string(data), "b.example") {
		t.Errorf("the damaged line is still there:\n%s", data)
	}
	if _, err := os.Stat(filepath.Join(dir, "stats.json.v1")); err != nil {
		t.Error("the damaged statistics were not kept")
	}
}

func TestWrongClock(t *testing.T) {
	c, _ := newCollector(t, nil)
	now := time.Now()
	c.Record(entry(now, "1.1.1.1", "a.example", StatusProcessed))
	// The clock was wrong for a moment
	c.Record(entry(now.AddDate(1, 0, 0), "1.1.1.1", "future.example", StatusProcessed))
	c.Record(entry(now, "1.1.1.1", "a.example", StatusProcessed))
	if s := c.computeSummary("24h", 10); s.Total == 0 || s.Series[23].Total == 0 {
		t.Errorf("queries after the correction are lost: %+v", s)
	}
}

func TestHourStart(t *testing.T) {
	zone := time.Local
	defer func() { time.Local = zone }()
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	time.Local = berlin
	// The clock is set back from 3:00 to 2:00: this hour exists twice
	first := time.Date(2026, 10, 25, 0, 30, 0, 0, time.UTC)
	second := first.Add(time.Hour)
	if a, b := hourStart(first), hourStart(second); b-a != 3600 || a != first.Unix()-1800 {
		t.Errorf("%d and %d", a, b)
	}
	india, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip(err)
	}
	time.Local = india
	if at := time.Unix(hourStart(first), 0).In(india); at.Minute() != 0 || at.Second() != 0 {
		t.Errorf("hour starts at %v", at)
	}
}

func TestDropRarest(t *testing.T) {
	m := map[string]int64{}
	for i := range 100 {
		m[fmt.Sprint(i)] = 100 // all equal: must not empty the map
	}
	m["top"] = 1000
	dropRarest(m, 80)
	if len(m) != 80 || m["top"] != 1000 {
		t.Errorf("%d names left, top %d", len(m), m["top"])
	}
}

func TestQueryLogSearch(t *testing.T) {
	c, _ := newCollector(t, nil)
	now := time.Now()
	for i := range 30 {
		c.Record(entry(now, "192.168.1.2", fmt.Sprintf("site%d.example", i), StatusProcessed))
	}
	blocked := entry(now, "192.168.1.3", "ads.example", StatusBlocked)
	blocked.ClientName, blocked.Rule, blocked.QType = "Anna’s Phone", "||ads.example^", "AAAA"
	c.Record(blocked)
	c.Record(entry(now, "192.168.1.3", "xn--e1afmkfd.xn--p1ai", StatusRewritten))

	count := func(f Filter) int { return len(c.QueryLog(f).Entries) }
	for name, got := range map[string][2]int{
		"everything":     {count(Filter{Limit: 100}), 32},
		"default limit":  {count(Filter{}), 32},
		"domain":         {count(Filter{Search: " SITE1 "}), 11},
		"client name":    {count(Filter{Search: "anna"}), 1},
		"rule":           {count(Filter{Search: "||ads"}), 1},
		"cyrillic":       {count(Filter{Search: "Пример"}), 1},
		"cyrillic part":  {count(Filter{Search: "мер.рф"}), 1},
		"nothing":        {count(Filter{Search: "missing"}), 0},
		"status":         {count(Filter{Status: StatusBlocked}), 1},
		"filtered":       {count(Filter{Status: "filtered"}), 2},
		"type":           {count(Filter{QType: "aaaa"}), 1},
		"client":         {count(Filter{Client: "192.168.1.3"}), 2},
		"client by name": {count(Filter{Client: "anna’s phone"}), 1},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %d entries, want %d", name, got[0], got[1])
		}
	}

	// Pages neither repeat nor skip anything
	seen := map[uint64]bool{}
	f := Filter{Limit: 7}
	for pages := 0; ; pages++ {
		p := c.QueryLog(f)
		for _, e := range p.Entries {
			if seen[e.ID] {
				t.Fatalf("entry %d twice", e.ID)
			}
			seen[e.ID] = true
		}
		if p.Next == 0 {
			if pages != 4 {
				t.Errorf("%d pages", pages+1)
			}
			break
		}
		f.OlderThan = p.Next
	}
	if len(seen) != 32 {
		t.Errorf("%d entries on all pages", len(seen))
	}
	if e, ok := c.QueryLogEntry(31); !ok || e.Domain != "ads.example" {
		t.Errorf("by id: %+v", e)
	}
}

func TestQueryLogFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	lines := func() int {
		data, _ := os.ReadFile(path)
		return strings.Count(string(data), "\n")
	}
	q := newQueryLog(path, 10)
	add := func(n int) {
		for range n {
			q.add(Entry{Domain: "a.example"})
		}
		q.save()
	}
	add(4)
	if add(3); lines() != 7 {
		t.Fatalf("%d lines", lines())
	}
	if q.save(); lines() != 7 {
		t.Error("nothing new, but the file changed")
	}
	// The file may contain old entries, but not more and more of them
	if add(9); lines() != 16 || len(q.buf) != 10 {
		t.Errorf("%d lines, %d entries", lines(), len(q.buf))
	}
	if add(9); lines() != 10 {
		t.Errorf("%d lines after tidying up", lines())
	}
	add(5)

	again := newQueryLog(path, 10)
	again.load("")
	if len(again.buf) != 10 || again.nextID != q.nextID || again.at(9).ID != q.at(9).ID || again.at(0).ID != q.at(0).ID {
		t.Errorf("loaded %d entries, next %d, want %d", len(again.buf), again.nextID, q.nextID)
	}
	again.resizeLocked(4)
	if again.save(); lines() != 4 || len(again.buf) != 4 {
		t.Errorf("%d lines, %d entries after making it smaller", lines(), len(again.buf))
	}
	again.resizeLocked(6)
	for range 5 {
		again.add(Entry{Domain: "b.example"})
	}
	if len(again.buf) != 6 || again.at(5).ID != again.nextID-1 {
		t.Errorf("%d entries after making it larger", len(again.buf))
	}
	again.clear()
	if again.save(); lines() != 0 {
		t.Errorf("%d lines after deleting the log", lines())
	}
}

func TestAnonymousAndDisabled(t *testing.T) {
	c, _ := newCollector(t, func(c *config.Config) { c.QueryLog.AnonymizeClientIP = true })
	c.Record(entry(time.Now(), "192.168.1.77", "a.example", StatusProcessed))
	if e := c.QueryLog(Filter{}).Entries[0]; e.Client != "192.168.1.0" {
		t.Errorf("client %s", e.Client)
	}
	cfg := config.DefaultConfig()
	cfg.QueryLog.Enabled, cfg.Stats.Enabled = false, false
	c.Apply(cfg)
	c.Record(entry(time.Now(), "192.168.1.77", "b.example", StatusProcessed))
	if n, s := len(c.QueryLog(Filter{}).Entries), c.Summary("24h", 5); n != 1 || s.Total != 1 || s.Enabled {
		t.Errorf("recorded although switched off: %d entries, total %d", n, s.Total)
	}
}

// Queries, saving and the web interface at the same time (run with -race)
func TestConcurrentUse(t *testing.T) {
	c, _ := newCollector(t, func(c *config.Config) { c.QueryLog.MaxEntries = 100 })
	var wg sync.WaitGroup
	stop := time.Now().Add(300 * time.Millisecond)
	run := func(f func(i int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; time.Now().Before(stop); i++ {
				f(i)
			}
		}()
	}
	for range 2 {
		run(func(i int) {
			e := entry(time.Now().Add(time.Duration(i%3)*3*time.Hour), "1.1.1.1", fmt.Sprint(i%500, ".example"), StatusBlocked)
			e.Upstream, e.Service = "u", "s"
			c.Record(e)
		})
	}
	run(func(int) { c.save(); c.ql.save() })
	run(func(int) { c.computeSummary("7d", 10); c.Export() })
	run(func(int) { c.QueryLog(Filter{Search: "1"}); c.RuntimeClients() })
	wg.Wait()
}
