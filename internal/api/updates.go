package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/crash"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/version"
)

const (
	releasesURL    = "https://api.github.com/repos/ClearNetSky/CNS-SOWA-SECURITY/releases/latest"
	updateInterval = 24 * time.Hour // this is what the settings promise
	updateRetry    = time.Hour      // after an error
	userAgent      = "SOWA-Security/" + version.Version
)

func itoa(n int) string { return strconv.Itoa(n) }

// updateInfo tells whether a newer release is available
type updateInfo struct {
	Enabled   bool   `json:"enabled"` // automatic checks
	Current   string `json:"current"`
	Latest    string `json:"latest,omitempty"`
	Available bool   `json:"available"`
	URL       string `json:"url,omitempty"`
	Notes     string `json:"notes,omitempty"`
	Published string `json:"published,omitempty"`
	Checked   int64  `json:"checked,omitempty"`
	Error     string `json:"error,omitempty"`
}

// updateChecker remembers the last answer. New versions are only looked for
// while somebody uses the web interface.
type updateChecker struct {
	url string
	run sync.Mutex // held during a check

	mu   sync.Mutex // guards the fields below
	last updateInfo
	at   time.Time
}

// state returns the last answer and whether it is time to ask again
func (u *updateChecker) state() (info updateInfo, due bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	wait := updateInterval
	if u.last.Error != "" {
		wait = updateRetry
	}
	return u.last, time.Since(u.at) > wait
}

// httpClient returns a client that resolves names with the bootstrap
// servers, so it works while this computer uses itself as DNS server
func (s *Server) httpClient(timeout time.Duration) *http.Client {
	return netutil.NewHTTPClient(netutil.BootstrapResolver(s.cfg.Snapshot().DNS.BootstrapDNS), timeout)
}

// updateCheck reports the latest release (?force=1 checks right now)
func (s *Server) updateCheck(w http.ResponseWriter, r *http.Request) {
	enabled := s.cfg.Snapshot().System.CheckUpdates
	info, due := s.updates.state()
	if force := r.URL.Query().Get("force") == "1"; force || enabled && due {
		s.updates.run.Lock()
		info = s.lookForUpdate(force)
		s.updates.run.Unlock()
	}
	info.Enabled, info.Current = enabled, version.Version
	ok(w, info)
}

// newVersion returns the version that can be installed, if there is one. It
// never waits: when the answer is too old, a new one is fetched in the
// background.
func (s *Server) newVersion() string {
	info, due := s.updates.state()
	if due && s.updates.run.TryLock() {
		go func() {
			defer s.updates.run.Unlock()
			defer func() {
				if rec := recover(); rec != nil {
					crash.Report("looking for a new version", rec)
				}
			}()
			s.lookForUpdate(false)
		}()
	}
	if !info.Available {
		return ""
	}
	return info.Latest
}

// lookForUpdate asks for the latest release; the caller holds run. The answer
// is kept for everybody, so it does not depend on the page that asked first:
// leaving it must not turn into an error that is shown for a long time.
func (s *Server) lookForUpdate(force bool) updateInfo {
	u := &s.updates
	info, due := u.state()
	if !force && !due {
		return info // another window was faster
	}
	client := s.httpClient(15 * time.Second)
	defer client.CloseIdleConnections()
	latest := fetchLatest(client, u.url)
	if latest.Error != "" {
		// What is known about the latest version is still true
		info.Error, info.Checked = latest.Error, latest.Checked
		latest = info
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.last, u.at = latest, time.Now()
	return latest
}

func fetchLatest(client *http.Client, url string) updateInfo {
	info := updateInfo{Checked: time.Now().Unix()}
	rel, err := func() (*release, error) {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
		case http.StatusNotFound:
			return nil, nil // nothing released yet
		default:
			return nil, fmt.Errorf("GitHub answered %s", resp.Status)
		}
		rel := new(release)
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(rel); err != nil {
			return nil, errors.New("unexpected answer from GitHub")
		}
		return rel, nil
	}()
	switch {
	case err != nil:
		info.Error = netutil.ExplainNetError(err).Error()
	case rel != nil:
		info.Latest = strings.TrimPrefix(rel.Tag, "v")
		info.Available = newerVersion(rel.Tag, version.Version)
		// Only link to the project itself, whatever the answer contains
		if strings.HasPrefix(rel.URL, "https://github.com/ClearNetSky/") {
			info.URL = rel.URL
		}
		info.Notes = rel.Body
		if len(info.Notes) > 8000 {
			info.Notes = strings.ToValidUTF8(info.Notes[:8000], "") + "…"
		}
		info.Published = rel.Published
	}
	return info
}

type release struct {
	Tag       string `json:"tag_name"`
	URL       string `json:"html_url"`
	Body      string `json:"body"`
	Published string `json:"published_at"`
}

// newerVersion reports whether version a is newer than b ("v2.1" > "2.0.3").
// Pre-releases ("2.0.0-beta") are older than the release itself.
func newerVersion(a, b string) bool {
	pa, prea := parseVersion(a)
	pb, preb := parseVersion(b)
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return prea == "" && preb != ""
}

func parseVersion(v string) (parts [4]int, pre string) {
	v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	v, _, _ = strings.Cut(v, "+")
	v, pre, _ = strings.Cut(v, "-")
	for i, p := range strings.SplitN(v, ".", len(parts)) {
		parts[i], _ = strconv.Atoi(p)
	}
	return parts, pre
}
