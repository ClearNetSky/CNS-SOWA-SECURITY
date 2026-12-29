package filtering

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

// webEngine creates an engine that downloads its lists from srv
func webEngine(t *testing.T, srv *httptest.Server, names ...string) (*Engine, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Load(dir + "/config.json")
	if err != nil {
		t.Fatal(err)
	}
	err = cfg.Update(func(c *config.Config) {
		c.Filtering.SafeBrowsing = false
		c.Filtering.BlockLists = nil
		for _, n := range names {
			c.Filtering.BlockLists = append(c.Filtering.BlockLists, webList(srv, n))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, dir, NewListStore(dir, srv.Client()))
	e.Start()
	t.Cleanup(e.Stop)
	return e, cfg
}

func webList(srv *httptest.Server, name string) config.BlockListConfig {
	return config.BlockListConfig{ID: name, Name: name, URL: srv.URL + "/" + name, Type: "url", Enabled: true}
}

func eventually(t *testing.T, what string, fn func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !fn(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still waiting: %s", what)
		}
	}
}

// The list "x" blocks x.example. The list "slow" is sent when release is closed.
func listServer(t *testing.T) (srv *httptest.Server, release chan struct{}) {
	t.Helper()
	release = make(chan struct{})
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.Trim(r.URL.Path, "/")
		if name == "slow" {
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprintf(w, "||%s.example^\n", name)
	}))
	t.Cleanup(srv.Close)
	return srv, release
}

func TestSlowListDoesNotDelayOthers(t *testing.T) {
	srv, release := listServer(t)
	e, cfg := webEngine(t, srv, "slow", "fast")
	blocks := func(name string) func() bool {
		return func() bool { return check(e, name+".example", nil).Blocked() }
	}
	eventually(t, "the fast list works", blocks("fast"))

	// The check downloads a new list; then it has to work at once
	added := webList(srv, "new")
	if _, err := e.ProbeList(context.Background(), ListSource{ID: added.ID, Name: added.Name, URL: added.URL}, false); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Update(func(c *config.Config) { c.Filtering.BlockLists = append(c.Filtering.BlockLists, added) }); err != nil {
		t.Fatal(err)
	}
	e.ApplyConfig()
	eventually(t, "the new list works", blocks("new"))

	// One that has to be downloaded follows after the slow one
	if err := cfg.Update(func(c *config.Config) {
		c.Filtering.BlockLists = append(c.Filtering.BlockLists, webList(srv, "later"))
	}); err != nil {
		t.Fatal(err)
	}
	e.ApplyConfig()
	if blocks("slow")() {
		t.Error("the slow list cannot be there yet")
	}
	if ls, _ := e.ListStatus("slow"); !ls.Updating {
		t.Error("the slow list is not shown as being updated")
	}
	close(release)
	eventually(t, "the slow list works", blocks("slow"))
	eventually(t, "the last list works", blocks("later"))
	eventually(t, "the worker is ready", func() bool { return !e.Status().Updating })
	if s := e.Status(); s.TotalRules != 4 || s.ActiveLists != 4 || len(s.Lists) != 4 {
		t.Errorf("status: %d rules in %d of %d lists", s.TotalRules, s.ActiveLists, len(s.Lists))
	}
}

func TestStopDuringDownload(t *testing.T) {
	srv, _ := listServer(t)
	e, _ := webEngine(t, srv, "slow")
	eventually(t, "the download runs", func() bool { ls, _ := e.ListStatus("slow"); return ls.Updating })
	start := time.Now()
	e.Stop()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("stopping took %v", d)
	}
	if m, _ := e.store.Meta("slow"); m.Error != "" {
		t.Errorf("stopping the program was taken for a problem of the list: %s", m.Error)
	}
}

// Nothing that a server sends by mistake may replace a working list
func TestBadAnswersKeepTheList(t *testing.T) {
	var answer atomic.Value
	answer.Store(func(w http.ResponseWriter) { fmt.Fprint(w, "||ads.example^\n") })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer.Load().(func(http.ResponseWriter))(w)
	}))
	defer srv.Close()
	e, _ := webEngine(t, srv, "list")
	works := func() bool { return check(e, "ads.example", nil).Blocked() }
	eventually(t, "the list works", works)

	for name, bad := range map[string]func(http.ResponseWriter){
		"empty":     func(w http.ResponseWriter) {},
		"web page":  func(w http.ResponseWriter) { fmt.Fprint(w, "\n<!doctype HTML><html>Sign in to the Wi-Fi</html>") },
		"not found": func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) },
		"cut off": func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "100")
			fmt.Fprint(w, "||other.example^\n")
		},
	} {
		answer.Store(bad)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		res, err := e.RefreshWait(ctx, true)
		cancel()
		if err != nil || res.Failed != 1 || len(res.Errors) != 1 {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
		if ls, _ := e.ListStatus("list"); !works() || ls.Error == "" || ls.Rules != 1 {
			t.Errorf("%s: %+v, still blocks: %v", name, ls, works())
		}
	}

	answer.Store(func(w http.ResponseWriter) { fmt.Fprint(w, "||new.example^\n") })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if res, err := e.RefreshWait(ctx, true, "list"); err != nil || res.Updated != 1 {
		t.Errorf("good again: %+v, %v", res, err)
	}
	if ls, _ := e.ListStatus("list"); works() || !check(e, "new.example", nil).Blocked() || ls.Error != "" {
		t.Errorf("the new version was not taken over: %+v", ls)
	}
}

func TestStalledDownload(t *testing.T) {
	old := stallTimeout
	stallTimeout = 200 * time.Millisecond
	defer func() { stallTimeout = old }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := range 4 { // slow, but it goes on
			fmt.Fprintf(w, "||ads%d.example^\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(80 * time.Millisecond)
		}
		if r.URL.Path == "/stalls" {
			<-r.Context().Done()
		}
	}))
	defer srv.Close()
	store := NewListStore(t.TempDir(), srv.Client())

	data, changed, err := store.Fetch(context.Background(), ListSource{ID: "slow", URL: srv.URL + "/slow"})
	if err != nil || !changed || strings.Count(string(data), "\n") != 4 {
		t.Errorf("slow server: %q, %v, %v", data, changed, err)
	}
	start := time.Now()
	_, _, err = store.Fetch(context.Background(), ListSource{ID: "stalls", URL: srv.URL + "/stalls"})
	if !errors.Is(err, errStalled) || time.Since(start) > 5*time.Second {
		t.Errorf("server that stops sending: %v after %v", err, time.Since(start))
	}
	if m, _ := store.Meta("stalls"); m.Error == "" {
		t.Error("the problem was not recorded")
	}
}

func TestPrune(t *testing.T) {
	srv, _ := listServer(t)
	store := NewListStore(t.TempDir(), srv.Client())
	for _, id := range []string{"used", "recent", "old"} {
		if _, _, err := store.Fetch(context.Background(), ListSource{ID: id, URL: srv.URL + "/" + id}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"used", "old"} {
		store.meta[id].Checked = time.Now().Add(-2 * keepUnused)
	}
	store.Prune(map[string]bool{"used": true})
	for id, want := range map[string]bool{"used": true, "recent": true, "old": false} {
		_, err := os.Stat(store.cachePath(id))
		if _, known := store.Meta(id); known != want || (err == nil) != want {
			t.Errorf("%s: known %v, file: %v", id, known, err)
		}
	}
}

func TestListFile(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "mine.txt", "\ufeff||first.example^\r\n||second.example^\r\n")
	store := NewListStore(dir, http.DefaultClient)
	src := ListSource{ID: "f", URL: path, File: true}
	data, changed, err := store.Fetch(context.Background(), src)
	if err != nil || !changed {
		t.Fatalf("%v, %v", changed, err)
	}
	if cl := compileList(src, data, false); cl.rules != 2 || cl.skipped != 0 {
		t.Errorf("%d rules, %d skipped", cl.rules, cl.skipped)
	}
	if _, changed, err = store.Fetch(context.Background(), src); err != nil || changed {
		t.Errorf("unchanged file: %v, %v", changed, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err = store.Fetch(context.Background(), src); err == nil {
		t.Error("no error for a missing file")
	}
	if m, _ := store.Meta("f"); m.Error == "" {
		t.Error("the problem was not recorded")
	}
}

func TestInternationalRules(t *testing.T) {
	b := NewBuilder(ParseOptions{Custom: true})
	for _, line := range []string{"||реклама.рф^", "*.Пример.РФ", "сайт.example", "@@||хороший.реклама.рф^", "10.0.0.5 принтер.дом"} {
		if n, ok := b.AddLine(line, 0); !ok || n == 0 {
			t.Errorf("%s is not understood", line)
		}
	}
	rs := b.RuleSet()
	for name, want := range map[string][2]bool{
		"реклама.рф":         {true, false},
		"а.реклама.рф":       {true, false},
		"хороший.реклама.рф": {false, true},
		"www.пример.рф":      {true, false},
		"сайт.example":       {true, false},
		"другой.рф":          {false, false},
	} {
		_, blocked, allowed := rs.Check(NormalizeQueryDomain(name))
		if blocked != want[0] || allowed != want[1] {
			t.Errorf("%s: blocked %v, allowed %v", name, blocked, allowed)
		}
	}
	if ips, ok := rs.HostsIPs(NormalizeQueryDomain("принтер.дом")); !ok || len(ips) != 1 {
		t.Errorf("printer: %v", ips)
	}
}
