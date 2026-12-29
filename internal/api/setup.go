package api

import (
	"net/http"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
)

// presetRequest selects a protection level of the setup assistant
type presetRequest struct {
	Level     string `json:"level"`     // basic | strict | family
	Community bool   `json:"community"` // also add the recommended community list
}

// setupPreset switches to a protection level in one configuration change
func (s *Server) setupPreset(w http.ResponseWriter, r *http.Request) {
	var req presetRequest
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	if err := s.update(func(c *config.Config) error { return applyPreset(c, req) }); err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]bool{"ok": true})
}

// applyPreset configures a protection level:
//
//	basic  — advertising, trackers and dangerous sites
//	strict — also adult content, gambling and similar; safe search
//	family — also parental control
//
// Lists, rules and devices added by the user stay as they are.
func applyPreset(c *config.Config, req presetRequest) error {
	if req.Level != "basic" && req.Level != "strict" && req.Level != "family" {
		return badRequest("level must be basic, strict or family")
	}
	content, family := req.Level != "basic", req.Level == "family"

	f := &c.Filtering
	f.Enabled, f.PausedUntil = true, 0
	f.SafeBrowsing = true
	for i := range f.BlockLists {
		if l := &f.BlockLists[i]; l.Default {
			l.Enabled = content || l.Category != "content"
		}
	}

	f.SafeSearch.Enabled = content
	f.SafeSearch.YouTube = family // the restricted mode also hides harmless videos

	p := &f.Parental
	p.Enabled = family
	if family {
		p.ForceSafeSearch = true
		p.BlockAdult, p.BlockGambling, p.BlockDating = true, true, true
		p.BlockDrugs, p.BlockViolence, p.BlockBypass = true, true, true
	}

	if rec, found := filtering.CatalogByID(filtering.RecommendedList); found && req.Community {
		for i := range f.BlockLists {
			if f.BlockLists[i].URL == rec.URL {
				f.BlockLists[i].Enabled = true
				return nil
			}
		}
		f.BlockLists = append(f.BlockLists, config.BlockListConfig{
			ID: config.ListID(rec.URL), Name: rec.Name, URL: rec.URL, Type: "url", Enabled: true, Category: "ads",
		})
	}
	return nil
}
