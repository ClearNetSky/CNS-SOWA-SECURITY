package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/stats"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/version"
)

func (s *Server) protectionState() map[string]interface{} {
	until := s.filter.PausedUntil()
	var enabled bool
	s.cfg.Read(func(c *config.Config) { enabled = c.Filtering.Enabled })
	out := map[string]interface{}{
		"enabled": enabled,
		"active":  s.filter.ProtectionEnabled(),
	}
	if !until.IsZero() {
		out["paused_until"] = until.Unix()
	}
	return out
}

// visitor tells whether the device that shows the interface uses this DNS
// server: the first thing to check when blocking does not work
func (s *Server) visitor(r *http.Request, anonymized bool) map[string]interface{} {
	addr, err := parseAddr(clientIP(r))
	if err != nil {
		return nil
	}
	out := map[string]interface{}{"ip": addr.String()}
	if anonymized {
		return out // addresses are not stored completely
	}
	ips := map[string]bool{addr.String(): true}
	local := addr.IsLoopback()
	for _, ip := range netutil.LocalIPs() {
		if a, found := netip.AddrFromSlice(ip); found && a.Unmap() == addr {
			local = true
		}
	}
	if local { // the browser runs on the server itself
		out["local"] = true
		ips["127.0.0.1"], ips["::1"] = true, true
		for _, ip := range netutil.LocalIPs() {
			ips[ip.String()] = true
		}
	}
	out["last_query"] = unix(s.stats.LastSeen(ips))
	return out
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	fs := s.filter.Status()
	failed := 0
	for _, l := range fs.Lists {
		if l.Error != "" && !l.Loaded {
			failed++
		}
	}
	var addrs []string // the primary one first
	used := netutil.PrimaryIPv4()
	if used != nil {
		addrs = append(addrs, used.String())
	}
	for _, ip := range netutil.LocalIPs() {
		if a := ip.String(); ip.To4() != nil && !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	if bind := net.ParseIP(snap.DNS.BindHost); bind != nil && !bind.IsUnspecified() {
		used = bind // the only one that answers
	}
	filters := map[string]interface{}{
		"updating":         fs.Updating,
		"last_refresh":     fs.LastRefresh,
		"total_rules":      fs.TotalRules,
		"active_lists":     fs.ActiveLists,
		"lists_failed":     failed,
		"custom_rules":     fs.CustomRules,
		"rewrites":         fs.Rewrites,
		"safe_browsing":    snap.Filtering.SafeBrowsing,
		"safe_search":      snap.Filtering.SafeSearch.Enabled,
		"parental":         snap.Filtering.Parental.Enabled,
		"blocked_services": len(snap.Filtering.BlockedServices),
	}
	if list := s.suggestList(snap, &fs); list != nil {
		filters["suggest"] = list
	}
	resp := map[string]interface{}{
		"version":    version.Version,
		"os":         runtime.GOOS,
		"uptime":     int64(time.Since(s.start).Seconds()),
		"started":    s.start.Unix(),
		"protection": s.protectionState(),
		"dns": map[string]interface{}{
			"running":  s.dns.IsRunning(),
			"error":    s.dns.LastError(),
			"bind":     snap.DNS.BindHost,
			"port":     snap.DNS.Port,
			"warnings": s.dns.Warnings(),
			"doh":      map[string]interface{}{"enabled": snap.DNS.DOHEnabled, "port": snap.DNS.DOHPort},
			"dot":      map[string]interface{}{"enabled": snap.DNS.DOTEnabled, "port": snap.DNS.DOTPort},
			"cache":    s.dns.CacheStats(),
		},
		"filtering": filters,
		"upstreams": s.dns.UpstreamStatus(),
		"clients":   len(snap.Clients),
		"addresses": addrs,
		"temporary": netutil.IsDynamic(used), // assigned by the router, can change
		"you":       s.visitor(r, snap.QueryLog.AnonymizeClientIP),
	}
	if s.install != "" {
		resp["install"] = s.install
		// Whoever used the server today is offline when the window is closed
		resp["fragile"] = time.Since(s.stats.LastSeen(nil)) < 24*time.Hour
	}
	if s.dhcp != nil {
		resp["dhcp"] = s.dhcp.Status()
	}
	if snap.System.CheckUpdates {
		resp["update"] = s.newVersion()
	}
	ok(w, resp)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	status := http.StatusOK
	state := "ok"
	if !s.dns.IsRunning() {
		status, state = http.StatusServiceUnavailable, "dns_down"
	}
	writeJSON(w, status, map[string]interface{}{"status": state, "version": version.Version})
}

// protection enables/disables filtering or pauses it for some minutes
func (s *Server) protection(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
		Pause   *int  `json:"pause"` // minutes; 0 resumes
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	err := s.update(func(c *config.Config) error {
		if req.Enabled != nil {
			c.Filtering.Enabled = *req.Enabled
			c.Filtering.PausedUntil = 0
		}
		if req.Pause != nil {
			if *req.Pause < 0 || *req.Pause > 7*24*60 {
				return badRequest("pause must be between 0 minutes and 7 days")
			}
			if *req.Pause == 0 {
				c.Filtering.PausedUntil = 0
			} else {
				c.Filtering.Enabled = true
				c.Filtering.PausedUntil = time.Now().Add(time.Duration(*req.Pause) * time.Minute).Unix()
			}
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, s.protectionState())
}

func (s *Server) systemInfo(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	exe, _ := os.Executable()
	ok(w, map[string]interface{}{
		"version":     version.Version,
		"go":          runtime.Version(),
		"os":          runtime.GOOS,
		"arch":        runtime.GOARCH,
		"cpus":        runtime.NumCPU(),
		"goroutines":  runtime.NumGoroutine(),
		"memory_mb":   float64(mem.Alloc) / (1 << 20),
		"sys_mb":      float64(mem.Sys-mem.HeapReleased) / (1 << 20), // taken from the system
		"uptime":      int64(time.Since(s.start).Seconds()),
		"pid":         os.Getpid(),
		"executable":  exe,
		"hostname":    hostname(),
		"config_path": config.Path(),
		"install":     s.install,
		"handover":    s.handover != nil && netutil.IsOwn(net.ParseIP(clientIP(r))),
	})
}

// toService lets the service go on instead of the program in a window
func (s *Server) toService(w http.ResponseWriter, r *http.Request) {
	if s.handover == nil {
		fail(w, badRequest("the program already runs in the background"))
		return
	}
	if !netutil.IsOwn(net.ParseIP(clientIP(r))) {
		// Nobody would see the question of Windows
		fail(w, badRequest("this is only possible in a browser on the computer with S.O.W.A Security"))
		return
	}
	if !s.handing.TryLock() {
		fail(w, conflict("Windows is already asking for the permission"))
		return
	}
	defer s.handing.Unlock()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute)) // people take their time
	if err := s.handover(); err != nil {
		log.Printf("[Main] The service cannot take over: %v", err)
		fail(w, conflict(err.Error()))
		return
	}
	ok(w, map[string]interface{}{"ok": true})
}

// systemLog returns the most recent lines of the application log
func (s *Server) systemLog(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if n <= 0 || n > 1000 {
		n = 300
	}
	lines, path := []string{}, ""
	if s.logs != nil {
		lines, path = s.logs.Tail(n), s.logs.Path()
	}
	ok(w, map[string]interface{}{"lines": lines, "path": path})
}

// ---------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------

func (s *Server) statsSummary(w http.ResponseWriter, r *http.Request) {
	top, _ := strconv.Atoi(r.URL.Query().Get("top"))
	sum := s.stats.Summary(r.URL.Query().Get("period"), top)
	// Attach client names
	type namedKV struct {
		stats.KV
		Label string `json:"label,omitempty"`
	}
	clients := make([]namedKV, 0, len(sum.TopClients))
	for _, kv := range sum.TopClients {
		n := namedKV{KV: kv}
		if addr, err := parseAddr(kv.Name); err == nil {
			n.Label = s.filter.ClientName(addr, "")
		} else {
			n.Label = s.filter.ClientName(addr, kv.Name) // a ClientID
		}
		clients = append(clients, n)
	}
	services := make([]namedKV, 0, len(sum.TopServices))
	for _, kv := range sum.TopServices {
		n := namedKV{KV: kv}
		if svc, found := filtering.ServiceByID(kv.Name); found {
			n.Label = svc.Name
		}
		services = append(services, n)
	}
	ok(w, struct {
		*stats.Summary
		TopClients  []namedKV `json:"top_clients"`
		TopServices []namedKV `json:"top_services"`
	}{sum, clients, services})
}

func (s *Server) statsReset(w http.ResponseWriter, r *http.Request) {
	s.stats.Reset()
	ok(w, map[string]bool{"ok": true})
}

func (s *Server) statsExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", attachment("sowa-stats", "json"))
	w.Write(s.stats.Export())
}

func attachment(base, ext string) string {
	return fmt.Sprintf(`attachment; filename="%s-%s.%s"`, base, time.Now().Format("2006-01-02-1504"), ext)
}

func queryFilter(r *http.Request) stats.Filter {
	q := r.URL.Query()
	f := stats.Filter{
		Search: q.Get("search"),
		Status: q.Get("status"),
		Client: q.Get("client"),
		QType:  q.Get("qtype"),
	}
	f.OlderThan, _ = strconv.ParseUint(q.Get("older_than"), 10, 64)
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	return f
}

func (s *Server) queryLog(w http.ResponseWriter, r *http.Request) {
	ok(w, s.stats.QueryLog(queryFilter(r)))
}

func (s *Server) queryLogClear(w http.ResponseWriter, r *http.Request) {
	s.stats.ClearQueryLog()
	ok(w, map[string]bool{"ok": true})
}

func (s *Server) queryLogExport(w http.ResponseWriter, r *http.Request) {
	entries := s.stats.QueryLogAll(queryFilter(r))
	if r.URL.Query().Get("format") == "json" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", attachment("sowa-querylog", "json"))
		if entries == nil {
			entries = []stats.Entry{}
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", " ")
		_ = enc.Encode(entries)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", attachment("sowa-querylog", "csv"))
	w.Write([]byte("\xEF\xBB\xBF")) // UTF-8 BOM for Excel
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"time", "client", "client_name", "protocol", "domain", "type", "status", "reason",
		"rule", "list", "service", "answer", "rcode", "upstream", "elapsed_ms", "cached"})
	for _, e := range entries {
		row := []string{
			e.Time.Format(time.RFC3339), e.Client, e.ClientName, e.Protocol, e.Domain, e.QType, e.Status,
			e.Reason, e.Rule, e.ListName, e.Service, strings.Join(e.Answer, "; "), e.RCode, e.Upstream,
			strconv.FormatFloat(e.ElapsedMs, 'f', 2, 64), strconv.FormatBool(e.Cached),
		}
		for i := range row {
			row[i] = csvCell(row[i])
		}
		_ = cw.Write(row)
	}
	cw.Flush()
}

// csvCell keeps spreadsheets from running a cell as a formula: domain names
// and DNS answers come from strangers
func csvCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}
