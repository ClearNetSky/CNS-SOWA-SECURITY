package api

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/crash"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
)

// suggestion is a list that closes a gap in the protection
type suggestion struct {
	ID   string `json:"id,omitempty"` // set when the list is there, but turned off
	Name string `json:"name"`
	URL  string `json:"url"`
}

// suggestList returns the recommended list as long as most ads get through, for
// example after an update from version 1.x, which had no big ad list
func (s *Server) suggestList(c *config.Config, fs *filtering.Status) *suggestion {
	if fs.Updating || !s.dns.IsRunning() || !s.filter.ProtectionEnabled() || s.filter.BlocksAds() {
		return nil
	}
	for _, l := range fs.Lists {
		if l.Group == filtering.GroupBlock && !l.Loaded {
			return nil // this one may be the ad list
		}
	}
	rec, found := filtering.CatalogByID(filtering.RecommendedList)
	if !found {
		return nil
	}
	out := &suggestion{Name: rec.Name, URL: rec.URL}
	for _, l := range c.Filtering.BlockLists {
		if l.URL == rec.URL {
			if l.Enabled {
				return nil
			}
			out.ID = l.ID
		}
	}
	if !s.adsGetThrough(c.DNS.Upstreams) {
		return nil
	}
	return out
}

// adCheck remembers whether the upstream servers answer for ad servers. Some of
// them block ads themselves, then no list is missing.
type adCheck struct {
	mu      sync.Mutex
	asking  bool
	servers []string  // the upstream servers that were asked
	until   time.Time // how long the answer is good
	through bool
}

// adsGetThrough returns the last answer. When it is too old or came from other
// servers, they are asked in the background: the status never waits for them.
func (s *Server) adsGetThrough(servers []string) bool {
	a := &s.ads
	a.mu.Lock()
	defer a.mu.Unlock()
	if !slices.Equal(a.servers, servers) {
		a.servers, a.until, a.through = servers, time.Time{}, false
	}
	if !a.asking && time.Now().After(a.until) {
		a.asking = true
		go s.askForAds(servers)
	}
	return a.through
}

func (s *Server) askForAds(servers []string) {
	through, again := false, time.Minute
	defer func() {
		if rec := recover(); rec != nil {
			crash.Report("asking for ad servers", rec)
		}
		a := &s.ads
		a.mu.Lock()
		defer a.mu.Unlock()
		a.asking = false
		if slices.Equal(a.servers, servers) {
			a.through, a.until = through, time.Now().Add(again)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if got, err := s.dns.AdsGetThrough(ctx); err == nil {
		through, again = got, 15*time.Minute
	}
}
