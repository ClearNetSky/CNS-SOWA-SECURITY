package api

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/version"
)

func hostname() string {
	h, _ := os.Hostname()
	return h
}

type authSettings struct {
	Username   string `json:"username"`
	SessionTTL int    `json:"session_ttl"` // hours
}

func (s *Server) settingsGet(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	ok(w, map[string]interface{}{
		"web":      snap.Web,
		"stats":    snap.Stats,
		"querylog": snap.QueryLog,
		"system":   snap.System,
		"auth":     authSettings{Username: snap.Auth.Username, SessionTTL: snap.Auth.SessionTTL},
	})
}

func (s *Server) settingsPut(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	req := struct {
		Stats    config.StatsConfig    `json:"stats"`
		QueryLog config.QueryLogConfig `json:"querylog"`
		System   config.SystemConfig   `json:"system"`
		Auth     authSettings          `json:"auth"`
	}{snap.Stats, snap.QueryLog, snap.System, authSettings{SessionTTL: snap.Auth.SessionTTL}}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	switch {
	case req.Stats.RetentionDays < 1 || req.Stats.RetentionDays > 90:
		fail(w, &config.ValidationError{Field: "retention_days", Message: "statistics can be kept for 1–90 days"})
		return
	case req.QueryLog.MaxEntries < 100 || req.QueryLog.MaxEntries > 500000:
		fail(w, &config.ValidationError{Field: "max_entries", Message: "the query log can hold 100–500,000 entries"})
		return
	case req.Auth.SessionTTL < 1 || req.Auth.SessionTTL > 365*24:
		fail(w, &config.ValidationError{Field: "session_ttl", Message: "the session length must be between 1 hour and 1 year"})
		return
	}
	err := s.update(func(c *config.Config) error {
		c.Stats, c.QueryLog, c.System = req.Stats, req.QueryLog, req.System
		return nil
	})
	if err == nil && req.Auth.SessionTTL != snap.Auth.SessionTTL {
		err = s.cfg.Update(func(c *config.Config) { c.Auth.SessionTTL = req.Auth.SessionTTL })
	}
	if err != nil {
		fail(w, err)
		return
	}
	s.settingsGet(w, r)
}

// settingsWeb moves the web interface to another address
func (s *Server) settingsWeb(w http.ResponseWriter, r *http.Request) {
	prev := s.cfg.Snapshot().Web
	next := prev
	if err := decode(r, &next); err != nil {
		fail(w, err)
		return
	}
	next.BindHost = strings.TrimSpace(next.BindHost)
	next.CertFile, next.KeyFile = strings.TrimSpace(next.CertFile), strings.TrimSpace(next.KeyFile)
	if next.BindHost != "" && net.ParseIP(next.BindHost) == nil {
		fail(w, &config.ValidationError{Field: "bind_host", Message: "the listen address must be an IP address (e.g. 0.0.0.0)"})
		return
	}
	if next.Port < 1 || next.Port > 65535 {
		fail(w, &config.ValidationError{Field: "port", Message: "the port must be between 1 and 65535"})
		return
	}
	if next.TLS {
		if _, err := netutil.InspectKeyPair(next.CertFile, next.KeyFile); err != nil {
			fail(w, &config.ValidationError{Field: "cert_file", Message: err.Error()})
			return
		}
	}
	if next == prev {
		ok(w, map[string]interface{}{"ok": true, "restarting": false})
		return
	}
	if next.Port != prev.Port {
		// Make sure the port is free before leaving the current one
		ln, err := net.Listen("tcp", net.JoinHostPort(next.BindHost, itoa(next.Port)))
		if err != nil {
			fail(w, &config.ValidationError{Field: "port", Message: netutil.ExplainBindError(err).Error()})
			return
		}
		ln.Close()
	}
	if err := s.cfg.UpdateE(func(c *config.Config) error { c.Web = next; return nil }); err != nil {
		fail(w, err)
		return
	}
	scheme := "http"
	if next.TLS {
		scheme = "https"
	}
	ok(w, map[string]interface{}{"ok": true, "restarting": true, "scheme": scheme, "port": next.Port})
	s.restartWeb()
}

// ---------------------------------------------------------------------
// Backup and restore
// ---------------------------------------------------------------------

const backupFormat = 1

type backupFile struct {
	Format  int             `json:"sowa_backup"`
	Version string          `json:"version"`
	Created time.Time       `json:"created"`
	Config  json.RawMessage `json:"config"`
}

// backup downloads the configuration without the administrator account
func (s *Server) backup(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	snap.Auth = config.AuthConfig{SessionTTL: snap.Auth.SessionTTL}
	data, err := json.Marshal(snap)
	if err != nil {
		fail(w, err)
		return
	}
	out, err := json.MarshalIndent(backupFile{backupFormat, version.Version, time.Now().UTC().Truncate(time.Second), data}, "", "  ")
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", attachment("sowa-backup", "json"))
	w.Write(out)
}

// restore replaces the configuration by a backup (or a config.json of any
// version). The administrator account and the address of the web interface
// stay as they are, so a backup from another computer cannot lock you out.
func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		fail(w, badRequest("the file is too large"))
		return
	}
	var file backupFile
	if json.Unmarshal(data, &file) == nil && len(file.Config) > 0 {
		data = file.Config
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(data, &probe) != nil || probe["dns"] == nil || probe["filtering"] == nil {
		fail(w, badRequest("this is not a S.O.W.A Security backup"))
		return
	}
	c, err := config.Parse(data)
	if err != nil {
		fail(w, badRequest("the backup is damaged: "+err.Error()))
		return
	}
	if err := validateRestored(c); err != nil {
		fail(w, err)
		return
	}
	err = s.cfg.UpdateE(func(cur *config.Config) error {
		cur.DNS, cur.Filtering, cur.DHCP = c.DNS, c.Filtering, c.DHCP
		cur.Clients, cur.Access = c.Clients, c.Access
		cur.Stats, cur.QueryLog, cur.System = c.Stats, c.QueryLog, c.System
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]interface{}{"ok": true, "warnings": s.applyAll()})
}

func validateRestored(c *config.Config) error {
	if err := c.DNS.Validate(); err != nil {
		return err
	}
	if err := c.DHCP.Validate(); err != nil {
		return err
	}
	for i := range c.Filtering.DNSRewrites {
		if err := c.Filtering.DNSRewrites[i].Validate(); err != nil {
			return err
		}
	}
	for i := range c.Clients {
		if err := c.Clients[i].Validate(); err != nil {
			return err
		}
	}
	// Services may have been renamed or removed between versions
	known := func(ids []string) []string {
		out := []string{}
		for _, id := range ids {
			if _, found := filtering.ServiceByID(id); found {
				out = append(out, id)
			}
		}
		return out
	}
	c.Filtering.BlockedServices = known(c.Filtering.BlockedServices)
	for i := range c.Clients {
		c.Clients[i].BlockedServices = known(c.Clients[i].BlockedServices)
	}
	return nil
}
