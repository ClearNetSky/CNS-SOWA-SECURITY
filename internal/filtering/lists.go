package filtering

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/version"
)

const (
	// MaxListSize limits the size of a single downloaded filter list
	MaxListSize = 128 << 20
	// How long unused lists stay on the disk, so that switching parental
	// control off and on again does not download everything once more
	keepUnused = 7 * 24 * time.Hour
)

// stallTimeout ends a download when no more data arrives. The time for the
// whole download is not limited that strictly, because some connections are
// slow. (A variable for quick tests.)
var stallTimeout = 45 * time.Second

var errStalled = errors.New("the server stopped sending data")

// ListSource identifies a filter list
type ListSource struct {
	ID   string
	Name string
	URL  string // http(s) URL or, for File sources, a local path
	File bool
}

// ListMeta is the persisted download state of a list
type ListMeta struct {
	URL          string    `json:"url"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Hash         string    `json:"hash,omitempty"`
	Size         int64     `json:"size"`
	Updated      time.Time `json:"updated"` // content last changed
	Checked      time.Time `json:"checked"` // last successful check
	Error        string    `json:"error,omitempty"`
	ErrorAt      time.Time `json:"error_at,omitempty"`
}

// ListStore downloads filter lists and keeps a local copy of each, so the
// server starts filtering immediately on boot and keeps working offline.
type ListStore struct {
	dir       string // <data>/filters
	legacyDir string // <data>/blacklist (cache of versions < 2.0)
	client    *http.Client

	mu   sync.Mutex
	meta map[string]*ListMeta
}

// NewListStore creates a store in <dataDir>/filters
func NewListStore(dataDir string, client *http.Client) *ListStore {
	s := &ListStore{
		dir:       filepath.Join(dataDir, "filters"),
		legacyDir: filepath.Join(dataDir, "blacklist"),
		client:    client,
		meta:      make(map[string]*ListMeta),
	}
	_ = os.MkdirAll(s.dir, 0755)
	if b, err := os.ReadFile(s.metaPath()); err == nil {
		if err := json.Unmarshal(b, &s.meta); err != nil {
			log.Printf("[Filter] Ignoring corrupt %s: %v", s.metaPath(), err)
			s.meta = make(map[string]*ListMeta)
		}
	}
	return s
}

func (s *ListStore) metaPath() string { return filepath.Join(s.dir, "meta.json") }

func (s *ListStore) cachePath(id string) string {
	return filepath.Join(s.dir, sanitizeFilename(id)+".txt")
}

// Meta returns a copy of the download state of a list
func (s *ListStore) Meta(id string) (ListMeta, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.meta[id]; ok {
		return *m, true
	}
	return ListMeta{}, false
}

func (s *ListStore) saveMetaLocked() {
	b, err := json.MarshalIndent(s.meta, "", " ")
	if err != nil {
		return
	}
	if err := config.WriteFileAtomic(s.metaPath(), b, 0644); err != nil {
		log.Printf("[Filter] Failed to save list metadata: %v", err)
	}
}

// Cached returns the locally stored copy of a list. For lists that were
// never downloaded by this version, the cache of older versions is used.
func (s *ListStore) Cached(src ListSource) ([]byte, bool) {
	if src.File {
		b, err := readLimited(src.URL)
		return b, err == nil
	}
	s.mu.Lock()
	m, known := s.meta[src.ID]
	stale := known && m.URL != src.URL // the list's URL was edited
	s.mu.Unlock()
	if stale {
		return nil, false
	}
	if b, err := os.ReadFile(s.cachePath(src.ID)); err == nil {
		return b, true
	}
	if src.Name != "" && !known {
		if b, err := os.ReadFile(filepath.Join(s.legacyDir, sanitizeFilename(src.Name)+".txt")); err == nil && len(b) > 0 {
			return b, true
		}
	}
	return nil, false
}

// NeedsUpdate reports whether a list should be re-checked
func (s *ListStore) NeedsUpdate(src ListSource, interval time.Duration) bool {
	if src.File {
		return true // cheap: compare hash
	}
	m, ok := s.Meta(src.ID)
	if !ok || m.Checked.IsZero() {
		return true
	}
	if interval <= 0 {
		return false
	}
	return time.Since(m.Checked) >= interval
}

// Fetch downloads (or re-reads) a list. Unchanged content is reported with
// changed=false; data is always the current content.
func (s *ListStore) Fetch(ctx context.Context, src ListSource) (data []byte, changed bool, err error) {
	if src.File {
		return s.fetchFile(src)
	}

	s.mu.Lock()
	prev := ListMeta{}
	if m, ok := s.meta[src.ID]; ok && m.URL == src.URL {
		prev = *m
	}
	s.mu.Unlock()

	cached, haveCache := s.Cached(src)
	if !haveCache {
		prev.ETag, prev.LastModified = "", ""
	}

	reading, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var resp *http.Response
	for attempt := 1; attempt <= 3; attempt++ {
		resp, err = s.request(reading, src.URL, prev)
		if err == nil && resp.StatusCode < 500 {
			break
		}
		if err == nil {
			resp.Body.Close()
			err = fmt.Errorf("server returned %s", resp.Status)
		}
		if ctx.Err() != nil || attempt == 3 {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(attempt*attempt) * time.Second):
		}
	}
	if err != nil {
		err = netutil.ExplainNetError(err)
		s.fail(ctx, src, err)
		return cached, false, err
	}
	defer resp.Body.Close()

	now := time.Now()
	switch {
	case resp.StatusCode == http.StatusNotModified && haveCache:
		s.mu.Lock()
		m := s.metaFor(src)
		m.Checked, m.Error, m.ErrorAt = now, "", time.Time{}
		s.saveMetaLocked()
		s.mu.Unlock()
		return cached, false, nil
	case resp.StatusCode != http.StatusOK:
		err = fmt.Errorf("server returned %s", resp.Status)
		s.fail(ctx, src, err)
		return cached, false, err
	}

	stalled := time.AfterFunc(stallTimeout, func() { cancel(errStalled) })
	defer stalled.Stop()
	body, err := io.ReadAll(io.LimitReader(watched{resp.Body, stalled}, MaxListSize+1))
	if err != nil {
		if errors.Is(context.Cause(reading), errStalled) {
			err = errStalled
		}
		err = fmt.Errorf("download interrupted: %w", netutil.ExplainNetError(err))
		s.fail(ctx, src, err)
		return cached, false, err
	}
	if len(body) > MaxListSize {
		err = fmt.Errorf("list is larger than %d MB", MaxListSize>>20)
		s.fail(ctx, src, err)
		return cached, false, err
	}
	if looksLikeHTML(body) {
		err = errors.New("the URL returned a web page, not a filter list")
		s.fail(ctx, src, err)
		return cached, false, err
	}
	if len(bytes.TrimSpace(body)) == 0 && len(bytes.TrimSpace(cached)) > 0 {
		// Never replace working protection by nothing
		err = errors.New("the server returned an empty list, keeping the previous version")
		s.fail(ctx, src, err)
		return cached, false, err
	}

	hash := hashBytes(body)
	changed = hash != prev.Hash || !haveCache
	etag, modified := resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	if changed {
		if err := config.WriteFileAtomic(s.cachePath(src.ID), body, 0644); err != nil {
			log.Printf("[Filter] Failed to cache list %q: %v", src.Name, err)
			// The old copy is still there: do not let the server say that
			// nothing changed next time
			hash, etag, modified = "", "", ""
		}
	}

	s.mu.Lock()
	m := s.metaFor(src)
	m.ETag, m.LastModified, m.Hash = etag, modified, hash
	m.Size = int64(len(body))
	m.Checked, m.Error, m.ErrorAt = now, "", time.Time{}
	if changed || m.Updated.IsZero() {
		m.Updated = now
	}
	s.saveMetaLocked()
	s.mu.Unlock()
	return body, changed, nil
}

// watched postpones a timer whenever data arrives
type watched struct {
	io.Reader
	timer *time.Timer
}

func (w watched) Read(p []byte) (int, error) {
	n, err := w.Reader.Read(p)
	w.timer.Reset(stallTimeout)
	return n, err
}

func (s *ListStore) request(ctx context.Context, url string, prev ListMeta) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "SOWA-Security/"+version.Version)
	if prev.ETag != "" {
		req.Header.Set("If-None-Match", prev.ETag)
	}
	if prev.LastModified != "" {
		req.Header.Set("If-Modified-Since", prev.LastModified)
	}
	return s.client.Do(req)
}

func (s *ListStore) fetchFile(src ListSource) ([]byte, bool, error) {
	data, err := readLimited(src.URL)
	if err != nil {
		s.fail(context.Background(), src, err)
		return nil, false, err
	}
	hash := hashBytes(data)
	now := time.Now()
	s.mu.Lock()
	m := s.metaFor(src)
	changed := m.Hash != hash
	save := changed || m.Error != "" // files are checked often
	m.Hash, m.Size, m.Checked, m.Error, m.ErrorAt = hash, int64(len(data)), now, "", time.Time{}
	if changed || m.Updated.IsZero() {
		m.Updated = now
	}
	if save {
		s.saveMetaLocked()
	}
	s.mu.Unlock()
	return data, changed, nil
}

// metaFor returns the (possibly new) meta of src; caller holds s.mu
func (s *ListStore) metaFor(src ListSource) *ListMeta {
	m, ok := s.meta[src.ID]
	if !ok || m.URL != src.URL {
		m = &ListMeta{URL: src.URL}
		s.meta[src.ID] = m
	}
	return m
}

// fail remembers why a list could not be updated. Downloads aborted by us
// (shutdown, closed browser tab) say nothing about the list.
func (s *ListStore) fail(ctx context.Context, src ListSource, err error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	s.mu.Lock()
	m := s.metaFor(src)
	m.Error, m.ErrorAt = err.Error(), time.Now()
	s.saveMetaLocked()
	s.mu.Unlock()
}

// Prune deletes cached files of lists that have not been used for a while
func (s *ListStore) Prune(keep map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for id, m := range s.meta {
		if !keep[id] && time.Since(m.Checked) > keepUnused {
			delete(s.meta, id)
			_ = os.Remove(s.cachePath(id))
			changed = true
		}
	}
	if changed {
		s.saveMetaLocked()
	}
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxListSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxListSize {
		return nil, fmt.Errorf("file is larger than %d MB", MaxListSize>>20)
	}
	return data, nil
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

func looksLikeHTML(b []byte) bool {
	head := b
	if len(head) > 512 {
		head = head[:512]
	}
	head = bytes.ToLower(bytes.TrimSpace(head))
	return bytes.HasPrefix(head, []byte("<!doctype html")) || bytes.HasPrefix(head, []byte("<html"))
}

// sanitizeFilename makes a string safe for use as a file name
func sanitizeFilename(name string) string {
	return strings.NewReplacer(
		"/", "_", "\\", "_", ":", "_", "*", "_", "?", "_",
		"\"", "_", "<", "_", ">", "_", "|", "_", " ", "_",
	).Replace(name)
}
