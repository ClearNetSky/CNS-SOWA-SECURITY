package filtering

import (
	"context"
	"fmt"
	"log"
	"runtime"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/crash"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
)

// List groups
const (
	GroupBlock        = "block"
	GroupAllow        = "allow"
	GroupSafeBrowsing = "safebrowsing"
	GroupParental     = "parental"
)

// ListState is the runtime state of a filter list
type ListState struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	URL      string    `json:"url"`
	Group    string    `json:"group"`
	Rules    int       `json:"rules"`
	Skipped  int       `json:"skipped"` // unsupported lines (cosmetic rules etc.)
	Loaded   bool      `json:"loaded"`
	Updating bool      `json:"updating"`
	Updated  time.Time `json:"updated,omitempty"` // content last changed
	Checked  time.Time `json:"checked,omitempty"` // last successful check
	Error    string    `json:"error,omitempty"`
}

// RefreshResult summarizes a refresh
type RefreshResult struct {
	Checked int      `json:"checked"`
	Updated int      `json:"updated"`
	Failed  int      `json:"failed"`
	Errors  []string `json:"errors,omitempty"`

	missing int // lists that are needed but have never been available
}

type refreshReq struct {
	ids   []string // empty = every list in use
	force bool     // check even if recently checked
	done  chan RefreshResult
}

type workerStatus struct {
	busy        bool
	lastRefresh time.Time
	lists       map[string]*ListState
}

// neededSource is a list required by the current configuration
type neededSource struct {
	ListSource
	allow bool
	group string
}

const (
	updateTick      = 15 * time.Minute       // how often outdated lists are looked for
	downloadTimeout = 15 * time.Minute       // big lists take long with a slow connection
	publishInterval = 500 * time.Millisecond // while downloading
)

// retryDelays is how long the worker waits before trying again to download
// lists that have never been available, e.g. when a computer boots faster
// than its Internet connection.
var retryDelays = []time.Duration{20 * time.Second, 40 * time.Second, 90 * time.Second, 5 * time.Minute}

// Start loads cached lists synchronously (fast, works offline), then
// starts the background worker that downloads missing and outdated lists.
func (e *Engine) Start() {
	start := time.Now()
	e.sync(syncOpts{})
	ix := e.idx.Load()
	n := 0
	for _, g := range []listGroup{ix.block, ix.allow, ix.sb} {
		n += len(g.lists)
	}
	log.Printf("[Filter] Loaded %d cached lists in %v", n, time.Since(start).Round(time.Millisecond))

	e.wg.Add(1)
	go e.worker()
}

// Stop aborts running downloads and stops the background worker
func (e *Engine) Stop() {
	e.cancel()
	e.wg.Wait()
}

// Refresh checks lists for updates in the background. With no ids every
// list in use is checked. The returned channel receives the result.
func (e *Engine) Refresh(force bool, ids ...string) <-chan RefreshResult {
	done := make(chan RefreshResult, 1)
	select {
	case e.refreshCh <- refreshReq{ids: ids, force: force, done: done}:
	default:
		done <- RefreshResult{Errors: []string{"an update is already queued"}}
	}
	return done
}

// RefreshWait refreshes and waits for the result (or ctx)
func (e *Engine) RefreshWait(ctx context.Context, force bool, ids ...string) (RefreshResult, error) {
	select {
	case r := <-e.Refresh(force, ids...):
		return r, nil
	case <-ctx.Done():
		return RefreshResult{}, ctx.Err()
	}
}

// ProbeList downloads a list and reports how many rules it contains,
// without adding it to the configuration.
func (e *Engine) ProbeList(ctx context.Context, src ListSource, allow bool) (rules int, err error) {
	data, _, err := e.store.Fetch(ctx, src)
	if err != nil {
		return 0, err
	}
	cl := compileList(src, data, allow)
	if cl.rules == 0 {
		return 0, fmt.Errorf("no supported rules found (%d lines skipped)", cl.skipped)
	}
	return cl.rules, nil
}

func (e *Engine) worker() {
	defer e.wg.Done()
	ticker := time.NewTicker(updateTick)
	defer ticker.Stop()
	retry := time.NewTimer(updateTick)
	retry.Stop()
	defer retry.Stop()
	attempt := 0

	run := func(o syncOpts) RefreshResult {
		res := e.sync(o)
		if e.parsed.Swap(false) {
			// The texts of the lists take several times more memory than the
			// rules. Go would keep it, but on a small computer others need it.
			debug.FreeOSMemory()
		}
		switch {
		case res.missing == 0:
			retry.Stop()
			attempt = 0
		case attempt < len(retryDelays):
			retry.Reset(retryDelays[attempt])
			attempt++
		}
		return res
	}

	// Initial pass: download missing lists and refresh outdated ones
	run(syncOpts{fetchMissing: true, fetchStale: true})

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-e.syncCh:
			// Do not wait for dead servers after every settings change
			run(syncOpts{fetchMissing: true, skipFailed: 5 * time.Minute})
		case req := <-e.refreshCh:
			res := run(syncOpts{fetchMissing: true, refresh: true, force: req.force, only: req.ids})
			req.done <- res
		case <-retry.C:
			run(syncOpts{fetchMissing: true})
		case <-ticker.C:
			run(syncOpts{fetchMissing: true, fetchStale: true})
		}
	}
}

type syncOpts struct {
	fetchMissing bool          // download lists without a local copy
	skipFailed   time.Duration // …except those that failed this recently
	fetchStale   bool          // re-check lists older than the update interval
	refresh      bool          // re-check the lists in only (empty = all)
	force        bool          // …even if they were checked a moment ago
	only         []string
}

// neededSources lists what the configuration uses, without duplicates
func neededSources(st *state) []neededSource {
	var out []neededSource
	seen := map[string]bool{}
	add := func(src ListSource, group string) {
		s := neededSource{ListSource: src, allow: group == GroupAllow, group: group}
		if key := compiledKey(s); src.URL != "" && !seen[key] {
			seen[key] = true
			out = append(out, s)
		}
	}
	for _, l := range st.blockLists {
		add(l, GroupBlock)
	}
	for _, l := range st.allowLists {
		add(l, GroupAllow)
	}
	if st.needSafeBrowsing {
		for _, l := range SafeBrowsingFeeds() {
			add(l, GroupSafeBrowsing)
		}
	}
	for _, id := range st.parentalCats {
		for _, l := range parentalCategory(id).Lists {
			add(l, GroupParental)
		}
	}
	return out
}

func compiledKey(s neededSource) string {
	if s.allow {
		return "allow:" + s.ID
	}
	return s.ID
}

func compileList(src ListSource, data []byte, allow bool) *compiledList {
	b := NewBuilder(ParseOptions{AllowAll: allow})
	_, skipped := b.AddText(data, 0)
	rs := b.RuleSet()
	return &compiledList{src: src, rs: rs, rules: rs.Count(), skipped: skipped, hash: hashBytes(data), loaded: time.Now()}
}

// sync makes the compiled lists match the configuration. It runs on the
// worker goroutine only (and once from Start before the worker exists).
func (e *Engine) sync(o syncOpts) RefreshResult {
	var res RefreshResult
	st := e.st.Load()
	needed := neededSources(st)

	only := map[string]bool{}
	for _, id := range o.only {
		only[id] = true
	}

	e.setBusy(true)
	defer e.setBusy(false)
	e.resetListStatus(needed)

	failedWithin := func(s neededSource, d time.Duration) bool {
		m, ok := e.store.Meta(s.ID)
		return ok && m.URL == s.URL && m.Error != "" && time.Since(m.ErrorAt) < d
	}

	// 1. Load lists from the local cache, to filter with them while downloading
	missing := e.loadCached(needed)

	var toFetch []neededSource
	for _, s := range needed {
		wanted := o.refresh && (len(only) == 0 || only[s.ID]) &&
			(o.force || e.store.NeedsUpdate(s.ListSource, time.Minute))
		stale := o.fetchStale && st.updateInterval > 0 &&
			e.store.NeedsUpdate(s.ListSource, st.updateInterval) && !failedWithin(s, time.Hour)
		if wanted || stale {
			toFetch = append(toFetch, s)
		}
	}
	if o.fetchMissing {
		for _, s := range missing {
			if !containsSource(toFetch, s) && !failedWithin(s, o.skipFailed) {
				toFetch = append(toFetch, s)
			}
		}
	}

	// 2. Download. Every list takes effect as soon as it arrives.
	if len(toFetch) > 0 {
		for _, s := range toFetch {
			e.updateListStatus(s.ID, func(ls *ListState) { ls.Updating = true })
		}
		var mu sync.Mutex
		e.whileApplying(toFetch, func() {
			e.parallel(toFetch, func(s neededSource) bool {
				ctx, cancel := context.WithTimeout(e.ctx, downloadTimeout)
				defer cancel()
				data, changed, err := e.store.Fetch(ctx, s.ListSource)
				_, have := e.compiledGet(compiledKey(s))
				if data != nil && (changed || !have) {
					e.storeCompiled(s, compileList(s.ListSource, data, s.allow))
					e.publishSoon()
				}
				mu.Lock()
				res.Checked++
				if err != nil {
					res.Failed++
					res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", s.Name, err))
				} else if changed {
					res.Updated++
				}
				mu.Unlock()
				if err != nil && e.ctx.Err() == nil {
					log.Printf("[Filter] Failed to update %q: %v%s", s.Name, err, netutil.NetErrorDetail(err))
				}
				e.updateListStatus(s.ID, func(ls *ListState) { ls.Updating = false })
				return err == nil
			})
		})
		if e.ctx.Err() != nil {
			return res // shutting down
		}
		e.statusMu.Lock()
		e.status.lastRefresh = time.Now()
		e.statusMu.Unlock()
		if res.Updated > 0 || res.Failed > 0 {
			log.Printf("[Filter] Lists checked: %d, updated: %d, failed: %d", res.Checked, res.Updated, res.Failed)
		}
	}

	// 3. Forget lists that are no longer used. The configuration may have
	// changed during the downloads, so look at the current one.
	st = e.st.Load()
	needed = neededSources(st)
	keep := map[string]bool{}
	cacheKeep := map[string]bool{}
	for _, s := range needed {
		keep[compiledKey(s)] = true
		cacheKeep[s.ID] = true
	}
	for id := range st.configured {
		cacheKeep[id] = true // disabled lists can be enabled again instantly
	}
	e.clMu.Lock()
	for k := range e.compiled {
		if !keep[k] {
			delete(e.compiled, k)
		}
	}
	for k := range keep {
		if e.compiled[k] == nil {
			res.missing++
		}
	}
	e.clMu.Unlock()
	e.publish()
	e.store.Prune(cacheKeep)
	e.refreshListStatus(needed)
	return res
}

// loadCached parses the local copies of lists that are not in memory yet and
// returns the lists without a copy
func (e *Engine) loadCached(needed []neededSource) (missing []neededSource) {
	var load []neededSource
	for _, s := range needed {
		if !e.adopt(s) {
			load = append(load, s)
		}
	}
	if len(load) == 0 {
		return nil
	}
	missing = e.parallel(load, func(s neededSource) bool {
		data, ok := e.store.Cached(s.ListSource)
		if ok {
			e.storeCompiled(s, compileList(s.ListSource, data, s.allow))
		}
		return ok
	})
	e.publish()
	return missing
}

// whileApplying runs a download and meanwhile keeps up with changes of the
// configuration. A list that was just added has already been downloaded by the
// check, so it must not wait until a slow server has sent another one.
func (e *Engine) whileApplying(downloading []neededSource, download func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		download()
	}()
	changed := false
	for {
		select {
		case <-e.syncCh:
			changed = true
			var ready []neededSource
			needed := neededSources(e.st.Load())
			for _, s := range needed {
				if !containsSource(downloading, s) {
					ready = append(ready, s)
				}
			}
			e.resetListStatus(needed)
			e.loadCached(ready)
		case <-done:
			if changed {
				e.requestSync() // new lists may have to be downloaded
			}
			return
		}
	}
}

// adopt reports whether a parsed copy of the list is in memory. Copies of
// lists whose address was edited are dropped, new names are taken over.
func (e *Engine) adopt(s neededSource) bool {
	key := compiledKey(s)
	e.clMu.Lock()
	defer e.clMu.Unlock()
	cl := e.compiled[key]
	switch {
	case cl == nil:
		return false
	case cl.src.URL != s.URL:
		delete(e.compiled, key)
		return false
	case cl.src.Name != s.Name:
		// Published lists are immutable (the query path reads them without
		// locking), so the renamed one is a copy that shares the rules
		cp := *cl
		cp.src.Name = s.Name
		e.compiled[key] = &cp
	}
	return true
}

func containsSource(list []neededSource, s neededSource) bool {
	for _, x := range list {
		if compiledKey(x) == compiledKey(s) {
			return true
		}
	}
	return false
}

// parallel runs fn over sources with bounded concurrency and returns the
// sources for which fn returned false.
func (e *Engine) parallel(sources []neededSource, fn func(neededSource) bool) []neededSource {
	workers := runtime.NumCPU()
	if workers > 4 {
		workers = 4
	}
	if workers < 2 {
		workers = 2
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failed []neededSource
	for _, s := range sources {
		wg.Add(1)
		sem <- struct{}{}
		go func(s neededSource) {
			ok := false
			defer func() {
				// Lists are loaded at every start: a bug triggered by one of
				// them must not make the program unusable
				if rec := recover(); rec != nil {
					crash.Report("filter list "+s.Name, rec)
				}
				if !ok {
					mu.Lock()
					failed = append(failed, s)
					mu.Unlock()
				}
				<-sem
				wg.Done()
			}()
			ok = fn(s)
		}(s)
	}
	wg.Wait()
	return failed
}

func (e *Engine) storeCompiled(s neededSource, cl *compiledList) {
	e.clMu.Lock()
	e.compiled[compiledKey(s)] = cl
	e.clMu.Unlock()
	e.parsed.Store(true)
	e.updateListStatus(s.ID, func(ls *ListState) {
		ls.Loaded = true
		ls.Rules = cl.rules
		ls.Skipped = cl.skipped
	})
}

func (e *Engine) compiledGet(key string) (*compiledList, bool) {
	e.clMu.Lock()
	defer e.clMu.Unlock()
	cl, ok := e.compiled[key]
	return cl, ok
}

// publish builds new indexes from the parsed lists and swaps them in. It
// always uses the current state, so it can be called from any goroutine.
func (e *Engine) publish() {
	e.pubMu.Lock()
	defer e.pubMu.Unlock()
	if e.pubTimer != nil {
		e.pubTimer.Stop()
		e.pubTimer = nil
	}
	st := e.st.Load()

	pick := func(sources []ListSource, allow bool) listGroup {
		var lists []*compiledList
		e.clMu.Lock()
		for _, src := range sources {
			if cl := e.compiled[compiledKey(neededSource{ListSource: src, allow: allow})]; cl != nil {
				lists = append(lists, cl)
			}
		}
		e.clMu.Unlock()
		return newListGroup(lists)
	}

	ix := &indexes{block: pick(st.blockLists, false), allow: pick(st.allowLists, true)}
	if st.needSafeBrowsing {
		ix.sb = pick(SafeBrowsingFeeds(), false)
	}
	for _, id := range st.parentalCats {
		cat := parentalCategory(id)
		ci := categoryIndex{id: cat.ID, name: cat.Name, group: pick(cat.Lists, false)}
		ci.builtin, ci.services = categoryBuiltin(cat)
		ix.parental = append(ix.parental, ci)
	}
	e.idx.Store(ix)
	e.published = time.Now()
}

// publishSoon publishes in the background, at most once per publishInterval
func (e *Engine) publishSoon() {
	e.pubMu.Lock()
	defer e.pubMu.Unlock()
	if e.pubTimer == nil {
		wait := publishInterval - time.Since(e.published)
		e.pubTimer = time.AfterFunc(max(wait, 0), e.publish)
	}
}

func parentalCategory(id string) ParentalCategory {
	for _, c := range ParentalCategories() {
		if c.ID == id {
			return c
		}
	}
	return ParentalCategory{}
}

type builtinCategory struct {
	rules    *RuleSet
	services []string
}

var builtinCache sync.Map // category ID → builtinCategory; the data is static

func categoryBuiltin(cat ParentalCategory) (*RuleSet, []string) {
	if v, ok := builtinCache.Load(cat.ID); ok {
		b := v.(builtinCategory)
		return b.rules, b.services
	}
	rules, services := compileCategoryBuiltin(cat)
	builtinCache.Store(cat.ID, builtinCategory{rules, services})
	return rules, services
}

// compileCategoryBuiltin compiles the built-in domains and services of a
// parental category. Src is the index into the returned service IDs, or -1
// for built-in domains.
func compileCategoryBuiltin(cat ParentalCategory) (*RuleSet, []string) {
	var ids []string
	seen := map[string]bool{}
	for _, id := range cat.Services {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, svc := range Services() {
		for _, g := range cat.ServiceGroups {
			if svc.Group == g && !seen[svc.ID] {
				seen[svc.ID] = true
				ids = append(ids, svc.ID)
			}
		}
	}
	b := NewBuilder(ParseOptions{})
	for _, d := range cat.Domains {
		b.AddLine("||"+d+"^", -1)
	}
	for i, id := range ids {
		if svc, ok := ServiceByID(id); ok {
			for _, r := range svc.Rules {
				b.AddLine(r, int32(i))
			}
		}
	}
	return b.RuleSet(), ids
}

// ---------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------

func (e *Engine) setBusy(b bool) {
	e.statusMu.Lock()
	e.status.busy = b
	e.statusMu.Unlock()
}

func (e *Engine) resetListStatus(needed []neededSource) {
	e.statusMu.Lock()
	defer e.statusMu.Unlock()
	old := e.status.lists
	e.status.lists = make(map[string]*ListState, len(needed))
	for _, s := range needed {
		ls := &ListState{ID: s.ID, Name: s.Name, URL: s.URL, Group: s.group}
		if prev, ok := old[s.ID]; ok && prev.URL == s.URL {
			ls.Rules, ls.Skipped, ls.Loaded, ls.Updating = prev.Rules, prev.Skipped, prev.Loaded, prev.Updating
		}
		e.status.lists[s.ID] = ls
	}
}

func (e *Engine) updateListStatus(id string, fn func(*ListState)) {
	e.statusMu.Lock()
	defer e.statusMu.Unlock()
	if ls, ok := e.status.lists[id]; ok {
		fn(ls)
	}
}

func (e *Engine) refreshListStatus(needed []neededSource) {
	for _, s := range needed {
		m, ok := e.store.Meta(s.ID)
		cl, have := e.compiledGet(compiledKey(s))
		e.updateListStatus(s.ID, func(ls *ListState) {
			if ok {
				ls.Updated, ls.Checked, ls.Error = m.Updated, m.Checked, m.Error
			}
			if have {
				ls.Loaded, ls.Rules, ls.Skipped = true, cl.rules, cl.skipped
			} else {
				ls.Loaded, ls.Rules = false, 0
			}
		})
	}
}

// Status describes the filtering engine for the UI
type Status struct {
	Enabled     bool        `json:"enabled"`
	PausedUntil int64       `json:"paused_until,omitempty"`
	Updating    bool        `json:"updating"`
	LastRefresh int64       `json:"last_refresh,omitempty"`
	TotalRules  int         `json:"total_rules"`  // of all lists that block, also those of the family protection
	ActiveLists int         `json:"active_lists"` // number of lists with these rules
	CustomRules int         `json:"custom_rules"`
	Rewrites    int         `json:"rewrites"`
	Lists       []ListState `json:"lists"`
}

// Status returns the current engine status
func (e *Engine) Status() Status {
	st := e.st.Load()
	s := Status{Enabled: st.enabled, CustomRules: st.custom.Count()}
	if st.pausedUntil.After(time.Now()) {
		s.PausedUntil = st.pausedUntil.Unix()
	}
	if st.rewrites != nil {
		s.Rewrites = len(st.rewrites.exact) + len(st.rewrites.wildcard)
	}

	e.statusMu.RLock()
	s.Updating = e.status.busy
	if !e.status.lastRefresh.IsZero() {
		s.LastRefresh = e.status.lastRefresh.Unix()
	}
	for _, ls := range e.status.lists {
		s.Lists = append(s.Lists, *ls)
	}
	e.statusMu.RUnlock()

	// Merge persisted download metadata
	for i := range s.Lists {
		ls := &s.Lists[i]
		if m, ok := e.store.Meta(ls.ID); ok {
			ls.Updated, ls.Checked, ls.Error = m.Updated, m.Checked, m.Error
		}
		if !ls.Checked.IsZero() { // also right after a restart
			s.LastRefresh = max(s.LastRefresh, ls.Checked.Unix())
		}
		if ls.Loaded && ls.Rules > 0 && ls.Group != GroupAllow {
			s.TotalRules += ls.Rules
			s.ActiveLists++
		}
	}
	sort.Slice(s.Lists, func(i, j int) bool {
		if s.Lists[i].Group != s.Lists[j].Group {
			return s.Lists[i].Group < s.Lists[j].Group
		}
		return s.Lists[i].Name < s.Lists[j].Name
	})
	if s.Lists == nil {
		s.Lists = []ListState{}
	}
	return s
}

// ListStatus returns the state of one list
func (e *Engine) ListStatus(id string) (ListState, bool) {
	e.statusMu.RLock()
	defer e.statusMu.RUnlock()
	if ls, ok := e.status.lists[id]; ok {
		out := *ls
		if m, ok := e.store.Meta(id); ok {
			out.Updated, out.Checked, out.Error = m.Updated, m.Checked, m.Error
		}
		return out, true
	}
	return ListState{}, false
}
