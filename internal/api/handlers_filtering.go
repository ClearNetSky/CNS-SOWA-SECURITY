package api

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	return a.Unmap(), err
}

// listView is a configured list with its runtime state
type listView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Type     string `json:"type"`
	Enabled  bool   `json:"enabled"`
	Default  bool   `json:"default"`
	Category string `json:"category,omitempty"`
	Rules    int    `json:"rules"`
	Loaded   bool   `json:"loaded"`
	Updating bool   `json:"updating"`
	Updated  int64  `json:"updated,omitempty"`
	Checked  int64  `json:"checked,omitempty"`
	Error    string `json:"error,omitempty"`
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func listViews(snap *config.Config, st filtering.Status) (block, allow []listView, feeds []filtering.ListState) {
	byID := map[string]filtering.ListState{}
	for _, l := range st.Lists {
		byID[l.ID] = l
		if l.Group == filtering.GroupSafeBrowsing || l.Group == filtering.GroupParental {
			feeds = append(feeds, l)
		}
	}
	view := func(id, name, url, typ string, enabled, def bool, cat string) listView {
		v := listView{ID: id, Name: name, URL: url, Type: typ, Enabled: enabled, Default: def, Category: cat}
		if ls, found := byID[id]; found {
			v.Rules, v.Loaded, v.Updating = ls.Rules, ls.Loaded, ls.Updating
			v.Updated, v.Checked, v.Error = unix(ls.Updated), unix(ls.Checked), ls.Error
		}
		return v
	}
	block = make([]listView, 0, len(snap.Filtering.BlockLists))
	for _, l := range snap.Filtering.BlockLists {
		block = append(block, view(l.ID, l.Name, l.URL, l.Type, l.Enabled, l.Default, l.Category))
	}
	allow = make([]listView, 0, len(snap.Filtering.WhiteLists))
	for _, l := range snap.Filtering.WhiteLists {
		allow = append(allow, view(l.ID, l.Name, l.URL, l.Type, l.Enabled, false, ""))
	}
	if feeds == nil {
		feeds = []filtering.ListState{}
	}
	return
}

func (s *Server) filteringGet(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	st := s.filter.Status()
	block, allow, feeds := listViews(snap, st)
	ok(w, map[string]interface{}{
		"enabled":              snap.Filtering.Enabled,
		"safe_browsing":        snap.Filtering.SafeBrowsing,
		"auto_update_interval": snap.Filtering.AutoUpdateInterval,
		"blocklists":           block,
		"allowlists":           allow,
		"feeds":                feeds,
		"custom_rules":         filtering.CountRules(snap.Filtering.CustomRules),
		"updating":             st.Updating,
		"last_refresh":         st.LastRefresh,
		"total_rules":          st.TotalRules,
	})
}

func (s *Server) filteringSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SafeBrowsing       *bool `json:"safe_browsing"`
		AutoUpdateInterval *int  `json:"auto_update_interval"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	err := s.update(func(c *config.Config) error {
		if req.SafeBrowsing != nil {
			c.Filtering.SafeBrowsing = *req.SafeBrowsing
		}
		if req.AutoUpdateInterval != nil {
			v := *req.AutoUpdateInterval
			if v < 0 || v > 24*30 {
				return &config.ValidationError{Field: "auto_update_interval", Message: "update interval must be 0–720 hours"}
			}
			c.Filtering.AutoUpdateInterval = v
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]bool{"ok": true})
}

type listRequest struct {
	Kind    string `json:"kind"` // block | allow
	Name    string `json:"name"`
	URL     string `json:"url"`
	Type    string `json:"type"` // url | file (auto-detected when empty)
	Enabled *bool  `json:"enabled"`
}

func normalizeListRequest(req *listRequest) error {
	req.Name = strings.TrimSpace(req.Name)
	req.URL = strings.TrimSpace(req.URL)
	if req.Kind == "" {
		req.Kind = "block"
	}
	if req.Kind != "block" && req.Kind != "allow" {
		return badRequest("kind must be block or allow")
	}
	if req.Type == "" {
		req.Type = "url"
		if !strings.HasPrefix(strings.ToLower(req.URL), "http://") && !strings.HasPrefix(strings.ToLower(req.URL), "https://") {
			req.Type = "file"
		}
	}
	if err := config.ValidateListSource(req.Type, req.URL); err != nil {
		return err
	}
	if req.Name == "" {
		req.Name = req.URL
		if i := strings.LastIndex(req.URL, "/"); i >= 0 && i < len(req.URL)-1 {
			req.Name = req.URL[i+1:]
		}
	}
	req.Name = shorten(req.Name, 120)
	return nil
}

// shorten cuts a text to at most n characters
func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func (s *Server) listAdd(w http.ResponseWriter, r *http.Request) {
	var req listRequest
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	if err := normalizeListRequest(&req); err != nil {
		fail(w, err)
		return
	}
	id := config.ListID(req.URL)
	if req.Kind == "allow" {
		id = config.ListID("allow:" + req.URL)
	}
	// The ID is made from the address, which can be changed later
	idTaken := false
	known := func(c *config.Config) error {
		for _, l := range c.Filtering.BlockLists {
			if req.Kind == "block" && strings.EqualFold(l.URL, req.URL) {
				return conflict("this list is already added: " + l.Name)
			}
			idTaken = idTaken || l.ID == id
		}
		for _, l := range c.Filtering.WhiteLists {
			if req.Kind == "allow" && strings.EqualFold(l.URL, req.URL) {
				return conflict("this list is already added: " + l.Name)
			}
			idTaken = idTaken || l.ID == id
		}
		return nil
	}
	if err := known(s.cfg.Snapshot()); err != nil {
		fail(w, err)
		return
	}
	if idTaken {
		id = config.NewID()
	}
	// Download it now so that problems are reported immediately
	const limit = 5 * time.Minute
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(limit + 10*time.Second))
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	rules, err := s.filter.ProbeList(ctx, filtering.ListSource{ID: id, Name: req.Name, URL: req.URL, File: req.Type == "file"}, req.Kind == "allow")
	if err != nil {
		fail(w, badRequest("cannot use this list: "+err.Error()))
		return
	}
	enabled := req.Enabled == nil || *req.Enabled
	err = s.update(func(c *config.Config) error {
		if err := known(c); err != nil {
			return err // added in another window in the meantime
		}
		if req.Kind == "allow" {
			c.Filtering.WhiteLists = append(c.Filtering.WhiteLists, config.WhiteListConfig{
				ID: id, Name: req.Name, URL: req.URL, Type: req.Type, Enabled: enabled})
		} else {
			c.Filtering.BlockLists = append(c.Filtering.BlockLists, config.BlockListConfig{
				ID: id, Name: req.Name, URL: req.URL, Type: req.Type, Enabled: enabled, Category: catalogCategory(req.URL)})
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]interface{}{"ok": true, "id": id, "rules": rules})
}

func catalogCategory(url string) string {
	for _, c := range filtering.Catalog() {
		if c.URL == url {
			switch c.Category {
			case "security":
				return "security"
			case "general", "regional":
				return "ads"
			}
			return "other"
		}
	}
	return "other"
}

func (s *Server) listUpdate(w http.ResponseWriter, r *http.Request) {
	id := pathID(r, "/api/filtering/lists/")
	var req struct {
		Name    *string `json:"name"`
		URL     *string `json:"url"`
		Enabled *bool   `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	err := s.update(func(c *config.Config) error {
		apply := func(name, url, typ *string, enabled *bool, def bool) error {
			if req.Name != nil {
				n := strings.TrimSpace(*req.Name)
				if n == "" {
					return &config.ValidationError{Field: "name", Message: "name cannot be empty"}
				}
				*name = shorten(n, 120)
			}
			if req.URL != nil && strings.TrimSpace(*req.URL) != *url {
				if def {
					return badRequest("the address of a built-in list cannot be changed")
				}
				u := strings.TrimSpace(*req.URL)
				if err := config.ValidateListSource(*typ, u); err != nil {
					return err
				}
				*url = u
			}
			if req.Enabled != nil {
				*enabled = *req.Enabled
			}
			return nil
		}
		for i := range c.Filtering.BlockLists {
			l := &c.Filtering.BlockLists[i]
			if l.ID == id {
				return apply(&l.Name, &l.URL, &l.Type, &l.Enabled, l.Default)
			}
		}
		for i := range c.Filtering.WhiteLists {
			l := &c.Filtering.WhiteLists[i]
			if l.ID == id {
				return apply(&l.Name, &l.URL, &l.Type, &l.Enabled, false)
			}
		}
		return notFound("list not found")
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]bool{"ok": true})
}

// listsToggle switches several lists on or off in one step
func (s *Server) listsToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs     []string `json:"ids"`
		Enabled bool     `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	want := map[string]bool{}
	for _, id := range req.IDs {
		want[id] = true
	}
	changed := 0
	err := s.update(func(c *config.Config) error {
		set := func(id string, enabled *bool) {
			if want[id] && *enabled != req.Enabled {
				*enabled = req.Enabled
				changed++
			}
		}
		for i := range c.Filtering.BlockLists {
			set(c.Filtering.BlockLists[i].ID, &c.Filtering.BlockLists[i].Enabled)
		}
		for i := range c.Filtering.WhiteLists {
			set(c.Filtering.WhiteLists[i].ID, &c.Filtering.WhiteLists[i].Enabled)
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]int{"changed": changed})
}

func (s *Server) listDelete(w http.ResponseWriter, r *http.Request) {
	id := pathID(r, "/api/filtering/lists/")
	err := s.update(func(c *config.Config) error {
		for i, l := range c.Filtering.BlockLists {
			if l.ID == id {
				c.Filtering.BlockLists = append(c.Filtering.BlockLists[:i], c.Filtering.BlockLists[i+1:]...)
				return nil
			}
		}
		for i, l := range c.Filtering.WhiteLists {
			if l.ID == id {
				c.Filtering.WhiteLists = append(c.Filtering.WhiteLists[:i], c.Filtering.WhiteLists[i+1:]...)
				return nil
			}
		}
		return notFound("list not found")
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]bool{"ok": true})
}

func (s *Server) listRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID    string `json:"id"`
		Force bool   `json:"force"`
		Wait  *bool  `json:"wait"`
	}
	_ = decode(r, &req)
	var ids []string
	if req.ID != "" {
		ids = []string{req.ID}
	}
	ch := s.filter.Refresh(true, ids...)
	if req.Wait != nil && !*req.Wait {
		ok(w, map[string]bool{"started": true})
		return
	}
	select {
	case res := <-ch:
		ok(w, res)
	case <-time.After(90 * time.Second): // less than the write timeout
		ok(w, map[string]bool{"started": true})
	case <-r.Context().Done():
	}
}

func (s *Server) catalog(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	added := map[string]bool{}
	for _, l := range snap.Filtering.BlockLists {
		added[l.URL] = true
	}
	type entry struct {
		filtering.CatalogEntry
		Added       bool `json:"added"`
		Recommended bool `json:"recommended,omitempty"`
	}
	out := make([]entry, 0, len(filtering.Catalog()))
	for _, c := range filtering.Catalog() {
		out = append(out, entry{c, added[c.URL], filtering.Recommended[c.ID]})
	}
	ok(w, out)
}

// ---------------------------------------------------------------------
// Custom rules
// ---------------------------------------------------------------------

func (s *Server) rulesGet(w http.ResponseWriter, r *http.Request) {
	ok(w, map[string]interface{}{"rules": s.cfg.Snapshot().Filtering.CustomRules})
}

func (s *Server) rulesPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rules []string `json:"rules"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	if len(req.Rules) > 100000 {
		fail(w, badRequest("too many rules (100 000 at most)"))
		return
	}
	var clean []string
	var invalid []string
	for _, line := range req.Rules {
		line = strings.TrimSpace(line)
		if len(line) > 4096 { // the beginning alone would be a different rule
			fail(w, badRequest("a rule is too long (4096 characters at most): "+shorten(line, 40)+"…"))
			return
		}
		clean = append(clean, line)
		if !filtering.ValidRule(line) {
			invalid = append(invalid, line)
		}
	}
	// Drop trailing empty lines
	for len(clean) > 0 && clean[len(clean)-1] == "" {
		clean = clean[:len(clean)-1]
	}
	if clean == nil {
		clean = []string{}
	}
	err := s.update(func(c *config.Config) error {
		c.Filtering.CustomRules = clean
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	if invalid == nil {
		invalid = []string{}
	}
	ok(w, map[string]interface{}{"ok": true, "count": len(clean), "unsupported": invalid})
}

// quickRule changes the user's rule for a domain with a button in the query
// log. The answer contains the action that takes the change back.
func (s *Server) quickRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
		Action string `json:"action"` // block | allow | remove
		Site   bool   `json:"site"`   // the whole site instead of one host name
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	domain := filtering.NormalizeQueryDomain(req.Domain)
	_, err := parseAddr(domain)
	isAddress := err == nil
	if !isAddress && !config.IsValidHostname(domain) {
		fail(w, badRequest("invalid domain"))
		return
	}
	if req.Site && !isAddress {
		if site, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
			domain = site
		}
	}
	block, allow := "||"+domain+"^", "@@||"+domain+"^"
	before := "remove"
	err = s.update(func(c *config.Config) error {
		rules := c.Filtering.CustomRules[:0:0]
		for _, rule := range c.Filtering.CustomRules {
			switch strings.TrimSpace(rule) {
			case block, domain:
				before = "block"
			case allow:
				before = "allow"
			default:
				rules = append(rules, rule)
			}
		}
		switch req.Action {
		case "block":
			rules = append(rules, block)
		case "allow":
			rules = append(rules, allow)
		case "remove":
		default:
			return badRequest("action must be block, allow or remove")
		}
		c.Filtering.CustomRules = rules
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]interface{}{"ok": true, "domain": domain, "before": before})
}

func (s *Server) checkDomain(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	domain := filtering.NormalizeQueryDomain(q.Get("domain"))
	if _, err := parseAddr(domain); err != nil && !config.IsValidHostname(domain) {
		fail(w, badRequest("enter a domain name"))
		return
	}
	qtype := dns.TypeA
	if t, found := dns.StringToType[strings.ToUpper(q.Get("type"))]; found {
		qtype = t
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	ok(w, s.dns.Explain(ctx, domain, strings.TrimSpace(q.Get("client")), qtype))
}

// ---------------------------------------------------------------------
// Safe search, parental control, services
// ---------------------------------------------------------------------

func (s *Server) safeSearchGet(w http.ResponseWriter, r *http.Request) {
	ok(w, s.cfg.Snapshot().Filtering.SafeSearch)
}

func (s *Server) safeSearchPut(w http.ResponseWriter, r *http.Request) {
	cur := s.cfg.Snapshot().Filtering.SafeSearch
	if err := decode(r, &cur); err != nil {
		fail(w, err)
		return
	}
	cur.Yahoo, cur.StartPage = false, false
	if err := s.update(func(c *config.Config) error { c.Filtering.SafeSearch = cur; return nil }); err != nil {
		fail(w, err)
		return
	}
	ok(w, cur)
}

type categoryInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Lists    int    `json:"lists"`
	Services int    `json:"services"`
	Domains  int    `json:"domains"`
}

func (s *Server) parentalGet(w http.ResponseWriter, r *http.Request) {
	var cats []categoryInfo
	for _, c := range filtering.ParentalCategories() {
		n := len(c.Services)
		for _, svc := range filtering.Services() {
			for _, g := range c.ServiceGroups {
				if svc.Group == g {
					n++
				}
			}
		}
		cats = append(cats, categoryInfo{ID: c.ID, Name: c.Name, Lists: len(c.Lists), Services: n, Domains: len(c.Domains)})
	}
	p := s.cfg.Snapshot().Filtering.Parental
	// The schedule follows this clock, which may be wrong or in another zone
	ok(w, map[string]interface{}{"settings": p, "categories": cats, "clock": time.Now().Format("2006-01-02T15:04:05")})
}

func (s *Server) parentalPut(w http.ResponseWriter, r *http.Request) {
	cur := s.cfg.Snapshot().Filtering.Parental
	cur.Schedule = nil
	if err := decode(r, &cur); err != nil {
		fail(w, err)
		return
	}
	if len(cur.Schedule) != 7 {
		cur.Schedule = s.cfg.Snapshot().Filtering.Parental.Schedule
	}
	for i, d := range cur.Schedule {
		if d.Enabled && (config.ParseHHMM(d.From) < 0 || config.ParseHHMM(d.To) < 0) {
			fail(w, &config.ValidationError{Field: "schedule", Message: "invalid time on day " + string(rune('1'+i))})
			return
		}
	}
	if err := s.update(func(c *config.Config) error { c.Filtering.Parental = cur; return nil }); err != nil {
		fail(w, err)
		return
	}
	ok(w, cur)
}

type serviceView struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Group string `json:"group"`
	Icon  string `json:"icon"`
	Rules int    `json:"rules"`
}

func (s *Server) servicesGet(w http.ResponseWriter, r *http.Request) {
	all := filtering.Services()
	list := make([]serviceView, 0, len(all))
	for _, svc := range all {
		list = append(list, serviceView{ID: svc.ID, Name: svc.Name, Group: svc.Group, Icon: svc.IconSVG, Rules: len(svc.Rules)})
	}
	w.Header().Set("Cache-Control", "private, max-age=0")
	ok(w, map[string]interface{}{
		"groups":   filtering.ServiceGroups,
		"services": list,
		"blocked":  s.cfg.Snapshot().Filtering.BlockedServices,
	})
}

func validServices(ids []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, id := range ids {
		if _, found := filtering.ServiceByID(id); !found {
			return nil, badRequest("unknown service: " + id)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

// servicesPut replaces the list of blocked services or changes single ones, so
// that pages open on two devices do not undo each other's changes
func (s *Server) servicesPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Blocked []string `json:"blocked"`
		Block   []string `json:"block"`
		Allow   []string `json:"allow"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	var ids []string
	err := s.update(func(c *config.Config) (err error) {
		if ids = req.Blocked; ids == nil {
			for _, id := range c.Filtering.BlockedServices {
				if !slices.Contains(req.Allow, id) {
					ids = append(ids, id)
				}
			}
			ids = append(ids, req.Block...)
		}
		if ids, err = validServices(ids); err == nil {
			c.Filtering.BlockedServices = ids
		}
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]interface{}{"blocked": ids})
}

// ---------------------------------------------------------------------
// DNS rewrites
// ---------------------------------------------------------------------

func (s *Server) rewritesGet(w http.ResponseWriter, r *http.Request) {
	ok(w, s.cfg.Snapshot().Filtering.DNSRewrites)
}

func (s *Server) rewriteAdd(w http.ResponseWriter, r *http.Request) {
	var rw config.DNSRewrite
	if err := decode(r, &rw); err != nil {
		fail(w, err)
		return
	}
	if err := rw.Validate(); err != nil {
		fail(w, err)
		return
	}
	rw.ID = config.NewID()
	err := s.update(func(c *config.Config) error {
		for _, e := range c.Filtering.DNSRewrites {
			if strings.EqualFold(e.Domain, rw.Domain) && strings.EqualFold(e.Answer, rw.Answer) {
				return conflict("this rewrite already exists")
			}
		}
		c.Filtering.DNSRewrites = append(c.Filtering.DNSRewrites, rw)
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, rw)
}

func (s *Server) rewriteUpdate(w http.ResponseWriter, r *http.Request) {
	id := pathID(r, "/api/rewrites/")
	var rw config.DNSRewrite
	if err := decode(r, &rw); err != nil {
		fail(w, err)
		return
	}
	if err := rw.Validate(); err != nil {
		fail(w, err)
		return
	}
	rw.ID = id
	err := s.update(func(c *config.Config) error {
		for i := range c.Filtering.DNSRewrites {
			if c.Filtering.DNSRewrites[i].ID == id {
				c.Filtering.DNSRewrites[i] = rw
				return nil
			}
		}
		return notFound("rewrite not found")
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, rw)
}

func (s *Server) rewriteDelete(w http.ResponseWriter, r *http.Request) {
	id := pathID(r, "/api/rewrites/")
	err := s.update(func(c *config.Config) error {
		for i, e := range c.Filtering.DNSRewrites {
			if e.ID == id {
				c.Filtering.DNSRewrites = append(c.Filtering.DNSRewrites[:i], c.Filtering.DNSRewrites[i+1:]...)
				return nil
			}
		}
		return notFound("rewrite not found")
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]bool{"ok": true})
}
