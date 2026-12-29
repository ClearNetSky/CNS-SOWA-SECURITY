// Package config holds the application configuration: its schema, defaults,
// migrations between schema versions and crash-safe persistence.
//
// Concurrency model: the *Config is shared by all components. Writers must use
// Update(); readers must either use Read() or take a deep copy with Snapshot().
// Hot paths (DNS query handling) never read the shared config directly: they
// work on immutable state compiled from a snapshot whenever the config changes.
package config

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// SchemaVersion is the current configuration schema version.
//
//	1 — releases up to 1.5.x
//	2 — 2.0: IDs for lists/rewrites/clients, per-day parental schedule,
//	    per-client settings that actually apply, stats/querylog sections
const SchemaVersion = 2

// Config represents the main application configuration
type Config struct {
	mu sync.RWMutex

	Schema int `json:"schema_version"`

	DNS       DNSConfig       `json:"dns"`
	Web       WebConfig       `json:"web"`
	Filtering FilteringConfig `json:"filtering"`
	DHCP      DHCPConfig      `json:"dhcp"`
	Clients   []ClientConfig  `json:"clients"`
	Access    AccessConfig    `json:"access"`
	Auth      AuthConfig      `json:"auth"`
	Stats     StatsConfig     `json:"stats"`
	QueryLog  QueryLogConfig  `json:"querylog"`
	System    SystemConfig    `json:"system"`
}

// Upstream modes
const (
	UpstreamLoadBalance = "load_balance"
	UpstreamParallel    = "parallel"
	UpstreamSequential  = "sequential"
)

// Blocking modes
const (
	BlockingDefault  = "default"   // 0.0.0.0 / :: for A/AAAA, empty answer otherwise
	BlockingNXDomain = "nxdomain"  // NXDOMAIN for everything
	BlockingRefused  = "refused"   // REFUSED for everything
	BlockingCustomIP = "custom_ip" // custom IPv4/IPv6 addresses
)

// DNSConfig holds DNS server configuration
type DNSConfig struct {
	// Listen addresses
	BindHost string `json:"bind_host"`
	Port     int    `json:"port"`

	// Upstream DNS servers
	Upstreams       []string `json:"upstreams"`
	UpstreamMode    string   `json:"upstream_mode"`    // load_balance | parallel | sequential
	UpstreamTimeout int      `json:"upstream_timeout"` // seconds
	BootstrapDNS    []string `json:"bootstrap_dns"`
	FallbackServers []string `json:"fallback_servers"`

	// Other servers for some domains, for example those of a company
	DomainServers []DomainServer `json:"domain_servers"`

	// Names of the devices at home: asked from the router
	LocalNames  bool   `json:"local_names"`
	LocalRouter string `json:"local_router"` // IP address; empty = found automatically

	// DNS-over-HTTPS server
	DOHEnabled bool   `json:"doh_enabled"`
	DOHPort    int    `json:"doh_port"`
	DOHCert    string `json:"doh_cert"`
	DOHKey     string `json:"doh_key"`

	// DNS-over-TLS server
	DOTEnabled bool   `json:"dot_enabled"`
	DOTPort    int    `json:"dot_port"`
	DOTCert    string `json:"dot_cert"`
	DOTKey     string `json:"dot_key"`

	// DNSCrypt (reserved; not implemented — kept so old configs still load)
	DNSCryptEnabled bool   `json:"dnscrypt_enabled"`
	DNSCryptPort    int    `json:"dnscrypt_port"`
	DNSCryptCert    string `json:"dnscrypt_cert"`

	// Cache settings
	CacheEnabled    bool `json:"cache_enabled"`
	CacheSize       int  `json:"cache_size"`
	CacheTTLMin     int  `json:"cache_ttl_min"`
	CacheTTLMax     int  `json:"cache_ttl_max"`
	CacheOptimistic bool `json:"cache_optimistic"`

	// Rate limiting (queries per second per client, 0 = disabled)
	RateLimit int `json:"rate_limit"`

	// When false, AAAA queries get an empty answer (IPv6 resolving disabled)
	EnableIPv6 bool `json:"enable_ipv6"`

	// EDNS Client Subnet (reserved)
	EDNSCSEnabled bool `json:"edns_cs_enabled"`

	// Blocking behaviour
	BlockingMode       string `json:"blocking_mode"`
	BlockingIPv4       string `json:"blocking_ipv4"`
	BlockingIPv6       string `json:"blocking_ipv6"`
	BlockedResponseTTL int    `json:"blocked_response_ttl"`

	// Block public domains that point to addresses inside the home network
	RebindingProtection bool `json:"rebinding_protection"`
}

// DomainServer sends the queries for some domains to certain servers
type DomainServer struct {
	Domains   []string `json:"domains"` // including all subdomains
	Upstreams []string `json:"upstreams"`
}

// WebConfig holds web interface configuration
type WebConfig struct {
	BindHost string `json:"bind_host"`
	Port     int    `json:"port"`
	TLS      bool   `json:"tls"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// FilteringConfig holds filtering-related settings
type FilteringConfig struct {
	Enabled            bool              `json:"enabled"`
	PausedUntil        int64             `json:"paused_until"` // unix seconds, 0 = not paused
	SafeSearch         SafeSearchConfig  `json:"safe_search"`
	Parental           ParentalConfig    `json:"parental"`
	SafeBrowsing       bool              `json:"safe_browsing"`
	BlockLists         []BlockListConfig `json:"blocklists"`
	WhiteLists         []WhiteListConfig `json:"whitelists"`
	CustomRules        []string          `json:"custom_rules"`
	BlockedServices    []string          `json:"blocked_services"`
	DNSRewrites        []DNSRewrite      `json:"dns_rewrites"`
	AutoUpdateInterval int               `json:"auto_update_interval"` // hours, 0 = disabled
}

// ParentalConfig holds parental control settings
type ParentalConfig struct {
	Enabled          bool `json:"enabled"`
	ForceSafeSearch  bool `json:"force_safe_search"`
	BlockAdult       bool `json:"block_adult"`
	BlockGambling    bool `json:"block_gambling"`
	BlockSocialMedia bool `json:"block_social_media"`
	BlockGaming      bool `json:"block_gaming"`
	BlockDating      bool `json:"block_dating"`
	BlockDrugs       bool `json:"block_drugs"`
	BlockVideo       bool `json:"block_video"`
	BlockViolence    bool `json:"block_violence"`
	BlockBypass      bool `json:"block_bypass"` // VPN / proxy / encrypted-DNS bypass

	ScheduleEnabled bool          `json:"schedule_enabled"`
	Schedule        []DaySchedule `json:"schedule"` // 7 entries: Monday … Sunday

	// Legacy (schema 1) schedule fields, migrated into Schedule
	ScheduleFrom string `json:"schedule_from,omitempty"`
	ScheduleTo   string `json:"schedule_to,omitempty"`
	WeekendFrom  string `json:"weekend_from,omitempty"`
	WeekendTo    string `json:"weekend_to,omitempty"`
}

// DaySchedule restricts internet access on one weekday to the [From, To] window.
// When To is earlier than From, the window ends on the next day. When Enabled
// is false the day is unrestricted.
type DaySchedule struct {
	Enabled bool   `json:"enabled"`
	From    string `json:"from"` // "07:00"
	To      string `json:"to"`   // "21:00"
}

// DNSRewrite maps a domain to a custom answer
type DNSRewrite struct {
	ID       string `json:"id"`
	Domain   string `json:"domain"` // example.com or *.example.com
	Answer   string `json:"answer"` // IPv4, IPv6 or a domain (CNAME)
	Disabled bool   `json:"disabled,omitempty"`
}

// SafeSearchConfig holds safe search settings for all search engines
type SafeSearchConfig struct {
	Enabled    bool `json:"enabled"`
	Google     bool `json:"google"`
	Bing       bool `json:"bing"`
	Yandex     bool `json:"yandex"`
	DuckDuckGo bool `json:"duckduckgo"`
	YouTube    bool `json:"youtube"`
	Ecosia     bool `json:"ecosia"`
	Brave      bool `json:"brave"`
	Pixabay    bool `json:"pixabay"`

	// Not enforceable via DNS; kept so old configs still load
	Yahoo     bool `json:"yahoo"`
	StartPage bool `json:"startpage"`
}

// BlockListConfig represents a blocklist configuration
type BlockListConfig struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Enabled  bool   `json:"enabled"`
	Type     string `json:"type"`               // "url" or "file"
	Default  bool   `json:"default"`            // default lists cannot be deleted
	Category string `json:"category,omitempty"` // security | content | ads | privacy | other
}

// WhiteListConfig represents an allowlist configuration
type WhiteListConfig struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	Enabled bool   `json:"enabled"`
	Type    string `json:"type"`
}

// DHCPConfig holds DHCP server settings
type DHCPConfig struct {
	Enabled       bool          `json:"enabled"`
	InterfaceName string        `json:"interface_name"`
	GatewayIP     string        `json:"gateway_ip"`
	SubnetMask    string        `json:"subnet_mask"`
	RangeStart    string        `json:"range_start"`
	RangeEnd      string        `json:"range_end"`
	LeaseDuration int           `json:"lease_duration"` // seconds
	StaticLeases  []StaticLease `json:"static_leases"`
}

// StaticLease is a persistent MAC → IP reservation
type StaticLease struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

// ClientConfig represents per-client (device) configuration
type ClientConfig struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	IDs  []string `json:"ids"` // IP addresses, CIDR ranges, MAC addresses, ClientIDs

	// When true the client follows the global settings; otherwise the
	// per-client switches below apply.
	UseGlobalConfig  bool `json:"use_global_config"`
	FilteringEnabled bool `json:"filtering_enabled"`
	SafeSearch       bool `json:"safe_search"`
	ParentalControl  bool `json:"parental_control"`
	SafeBrowsing     bool `json:"safe_browsing"`

	UseGlobalBlockedServices bool     `json:"use_global_blocked_services"`
	BlockedServices          []string `json:"blocked_services"`

	// Optional per-client upstream servers
	Upstreams []string `json:"upstreams"`

	// The device has no internet until this time (unix seconds). 0 = it has,
	// -1 = it gets it back when the user says so
	BlockedUntil int64 `json:"blocked_until"`
}

// AccessConfig holds access control settings
type AccessConfig struct {
	// Plain DNS queries from the Internet are refused. A list of allowed
	// clients replaces this.
	LocalOnly         bool     `json:"local_only"`
	AllowedClients    []string `json:"allowed_clients"`
	DisallowedClients []string `json:"disallowed_clients"`
	BlockedHosts      []string `json:"blocked_hosts"`
}

// AuthConfig holds authentication settings
type AuthConfig struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	SessionTTL   int    `json:"session_ttl"` // hours
}

// StatsConfig controls the statistics collector
type StatsConfig struct {
	Enabled       bool `json:"enabled"`
	RetentionDays int  `json:"retention_days"` // 1, 7, 30 or 90
}

// QueryLogConfig controls the query log
type QueryLogConfig struct {
	Enabled           bool `json:"enabled"`
	MaxEntries        int  `json:"max_entries"`
	AnonymizeClientIP bool `json:"anonymize_client_ip"`
}

// SystemConfig holds miscellaneous application settings
type SystemConfig struct {
	CheckUpdates bool `json:"check_updates"`
	VerboseLog   bool `json:"verbose_log"`
}

// DefaultConfig returns a new Config with sane defaults
func DefaultConfig() *Config {
	return &Config{
		Schema: SchemaVersion,
		DNS: DNSConfig{
			BindHost: "0.0.0.0",
			Port:     53,
			Upstreams: []string{
				"https://dns.cloudflare.com/dns-query",
				"https://dns.google/dns-query",
				"tls://1.1.1.1",
				"tls://8.8.8.8",
			},
			UpstreamMode:       UpstreamLoadBalance,
			UpstreamTimeout:    5,
			BootstrapDNS:       []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"},
			FallbackServers:    []string{"1.1.1.1", "8.8.8.8"},
			DomainServers:      []DomainServer{},
			LocalNames:         true,
			DOHPort:            443,
			DOTPort:            853,
			CacheEnabled:       true,
			CacheSize:          10000,
			CacheTTLMin:        60,
			CacheTTLMax:        86400,
			CacheOptimistic:    true,
			EnableIPv6:         true,
			BlockingMode:       BlockingDefault,
			BlockedResponseTTL: 10,
		},
		Web: WebConfig{
			BindHost: "0.0.0.0",
			Port:     8080,
		},
		Filtering: FilteringConfig{
			Enabled: true,
			SafeSearch: SafeSearchConfig{
				Enabled:    true,
				Google:     true,
				Bing:       true,
				Yandex:     true,
				DuckDuckGo: true,
				YouTube:    true,
				Ecosia:     true,
				Brave:      true,
				Pixabay:    true,
			},
			Parental: ParentalConfig{
				Enabled:         false,
				ForceSafeSearch: true,
				BlockAdult:      true,
				BlockGambling:   true,
				BlockDating:     true,
				BlockDrugs:      true,
				BlockViolence:   true,
				Schedule:        DefaultSchedule(),
			},
			SafeBrowsing:       true,
			BlockLists:         DefaultBlockLists(),
			WhiteLists:         []WhiteListConfig{},
			CustomRules:        []string{},
			BlockedServices:    []string{},
			DNSRewrites:        []DNSRewrite{},
			AutoUpdateInterval: 24,
		},
		DHCP: DHCPConfig{
			SubnetMask:    "255.255.255.0",
			LeaseDuration: 86400,
			StaticLeases:  []StaticLease{},
		},
		Clients: []ClientConfig{},
		Access: AccessConfig{
			LocalOnly:         true,
			AllowedClients:    []string{},
			DisallowedClients: []string{},
			BlockedHosts:      []string{},
		},
		Auth: AuthConfig{
			Username:   "admin",
			SessionTTL: 720, // 30 days
		},
		Stats: StatsConfig{
			Enabled:       true,
			RetentionDays: 7,
		},
		QueryLog: QueryLogConfig{
			Enabled:    true,
			MaxEntries: 10000,
		},
		System: SystemConfig{
			CheckUpdates: true,
		},
	}
}

// DefaultSchedule returns school-friendly allowed hours: 07:00–21:00 on
// weekdays and 08:00–23:00 on weekends.
func DefaultSchedule() []DaySchedule {
	s := make([]DaySchedule, 7)
	for i := range s {
		if i < 5 {
			s[i] = DaySchedule{Enabled: true, From: "07:00", To: "21:00"}
		} else {
			s[i] = DaySchedule{Enabled: true, From: "08:00", To: "23:00"}
		}
	}
	return s
}

// cnsList describes one of the default C.N.S S.O.W.A blocklists
type cnsList struct {
	name     string
	file     string
	category string
}

var cnsLists = []cnsList{
	{"CNS SOWA - Ads", "ads_blacklist.txt", "ads"},
	{"CNS SOWA - Scam", "scam_blacklist.txt", "security"},
	{"CNS SOWA - Virus", "virus_blacklist.txt", "security"},
	{"CNS SOWA - Phishing (Website Clones)", "website_clone_blacklist.txt", "security"},
	{"CNS SOWA - Spy", "spy_blacklist.txt", "privacy"},
	{"CNS SOWA - Stalker", "stalker_blacklist.txt", "security"},
	{"CNS SOWA - Malware (Illegal Content)", "illegal_content_blacklist.txt", "security"},
	{"CNS SOWA - Crypto Scam", "crypto_blacklist.txt", "security"},
	{"CNS SOWA - Gambling", "gambling_blacklist.txt", "content"},
	{"CNS SOWA - NSFW", "nsfw_blacklist.txt", "content"},
	{"CNS SOWA - Pornography", "pornographical_blacklist.txt", "content"},
	{"CNS SOWA - Adult (18+)", "teenager_blacklist.txt", "content"},
	{"CNS SOWA - Dating", "dating_blacklist.txt", "content"},
	{"CNS SOWA - Gore", "gore_blacklist.txt", "content"},
	{"CNS SOWA - Extremism", "extremism_blacklist.txt", "content"},
	{"CNS SOWA - Proxy Scam", "proxy_blacklist.txt", "security"},
	{"CNS SOWA - VPN Scam", "vpn_blacklist.txt", "security"},
	{"CNS SOWA - Redirection", "redirection_blacklist.txt", "security"},
	{"CNS SOWA - Adobe Spy", "adobe_blacklist.txt", "privacy"},
	{"CNS SOWA - Provider Spy", "providers_blacklist.txt", "privacy"},
	{"CNS SOWA - AI NSFW", "ai_blacklist.txt", "content"},
	{"CNS SOWA - Alcohol", "alcohol%20_blacklist.txt", "content"},
	{"CNS SOWA - Credit Scam", "credit_blacklist.txt", "security"},
	{"CNS SOWA - Maniac Content", "maniac_blacklist.txt", "content"},
	{"CNS SOWA - NSFW Search Engines", "search_engine_blacklist.txt", "content"},
	{"CNS SOWA - Dangerous Social Media", "social_media_blacklist.txt", "content"},
	{"CNS SOWA - Hidden Social Media", "under_find_social_media_blacklist.txt", "content"},
	{"CNS SOWA - Dangerous Video", "video_blacklist.txt", "content"},
	{"CNS SOWA - Human Trafficking", "human_blacklist.txt", "security"},
}

// CNSListBaseURL is where the C.N.S S.O.W.A blocklists are published
const CNSListBaseURL = "https://raw.githubusercontent.com/ClearNetSky/CNS-SOWA-DNS-BLACKLIST-FILTERING/main/blacklist"

// CNSListURL returns the download URL of a default list by file name
func CNSListURL(file string) string {
	return CNSListBaseURL + "/" + file
}

// DefaultBlockLists returns the default CNS-SOWA blocklists
func DefaultBlockLists() []BlockListConfig {
	result := make([]BlockListConfig, len(cnsLists))
	for i, l := range cnsLists {
		url := CNSListURL(l.file)
		result[i] = BlockListConfig{
			ID:       ListID(url),
			Name:     l.name,
			URL:      url,
			Enabled:  true,
			Type:     "url",
			Default:  true,
			Category: l.category,
		}
	}
	return result
}

// ListID derives a stable identifier for a filter list from its source
func ListID(source string) string {
	sum := sha1.Sum([]byte(strings.TrimSpace(source)))
	return "l" + hex.EncodeToString(sum[:])[:11]
}

// NewID returns a random short identifier
func NewID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", os.Getpid())
	}
	return hex.EncodeToString(b)
}

var configPath string

// SetConfigDir sets the directory for configuration files
func SetConfigDir(dir string) {
	configPath = filepath.Join(dir, "config.json")
}

// Path returns the configuration file
func Path() string { return configPath }

// GetConfigDir returns the configuration directory
func GetConfigDir() string {
	return filepath.Dir(configPath)
}

// Load reads configuration from disk, migrating older schemas. If the file is
// corrupt, the last known-good backup (config.json.bak) is tried before
// giving up, so a crash during a write can never brick the application.
func Load(path string) (*Config, error) {
	configPath = path

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			cfg := DefaultConfig()
			cfg.normalize()
			return cfg, cfg.Save()
		}
		return nil, fmt.Errorf("failed to read config: %w", err)
	}

	cfg, perr := parse(data)
	if perr != nil {
		log.Printf("[Config] ⚠ %s is corrupt (%v), trying backup", path, perr)
		bak, berr := os.ReadFile(path + ".bak")
		if berr != nil {
			return nil, fmt.Errorf("failed to parse config: %w", perr)
		}
		cfg, berr = parse(bak)
		if berr != nil {
			return nil, fmt.Errorf("failed to parse config and its backup: %w", perr)
		}
		_ = os.WriteFile(path+".corrupt", data, 0600)
		data = bak
		log.Printf("[Config] Restored configuration from backup")
	}

	from := cfg.Schema
	migrated := cfg.migrate()
	cfg.normalize()
	if migrated {
		log.Printf("[Config] Configuration migrated to schema v%d", SchemaVersion)
		// The earlier release cannot read the new file: keep the old one for
		// everybody who wants to go back
		old := fmt.Sprintf("%s.v%d", path, from)
		if _, err := os.Stat(old); os.IsNotExist(err) {
			if err := os.WriteFile(old, data, 0600); err != nil {
				log.Printf("[Config] Cannot keep a copy of the old configuration: %v", err)
			}
		}
		if err := cfg.Save(); err != nil {
			log.Printf("[Config] Warning: failed to save migrated config: %v", err)
		}
	}
	return cfg, nil
}

// parse decodes a config file on top of the defaults (so new fields get
// sensible values) and detects the schema version.
func parse(data []byte) (*Config, error) {
	cfg := DefaultConfig()
	// Old configs have no schema_version: default to 1 before decoding
	cfg.Schema = 1
	// encoding/json decodes array elements *into* existing slice elements,
	// merging with whatever was there. Slices of structs that have defaults
	// must therefore start empty, or default values would leak into the
	// entries read from the file.
	cfg.Filtering.BlockLists = nil
	cfg.Filtering.Parental.Schedule = nil
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if cfg.Filtering.BlockLists == nil {
		cfg.Filtering.BlockLists = DefaultBlockLists()
	}
	return cfg, nil
}

// Parse decodes, migrates and completes a configuration without saving it
// (used to restore backups)
func Parse(data []byte) (*Config, error) {
	cfg, err := parse(data)
	if err != nil {
		return nil, err
	}
	cfg.migrate()
	cfg.normalize()
	return cfg, nil
}

// migrate upgrades an older configuration to the current schema
func (c *Config) migrate() bool {
	if c.Schema >= SchemaVersion {
		return false
	}

	if c.Schema < 2 {
		// Parental schedule: weekday/weekend windows → per-day schedule
		p := &c.Filtering.Parental
		if len(p.Schedule) != 7 {
			wdFrom, wdTo := orDefault(p.ScheduleFrom, "07:00"), orDefault(p.ScheduleTo, "21:00")
			weFrom, weTo := orDefault(p.WeekendFrom, "08:00"), orDefault(p.WeekendTo, "23:00")
			p.Schedule = make([]DaySchedule, 7)
			for i := 0; i < 7; i++ {
				if i < 5 {
					p.Schedule[i] = DaySchedule{Enabled: true, From: wdFrom, To: wdTo}
				} else {
					p.Schedule[i] = DaySchedule{Enabled: true, From: weFrom, To: weTo}
				}
			}
		}
		p.ScheduleFrom, p.ScheduleTo, p.WeekendFrom, p.WeekendTo = "", "", "", ""

		// Per-client settings were partially ignored before 2.0. Keep what
		// the user configured for each client (custom settings), keep
		// following the global blocked services.
		for i := range c.Clients {
			cl := &c.Clients[i]
			cl.UseGlobalConfig = false
			cl.SafeBrowsing = c.Filtering.SafeBrowsing
			cl.UseGlobalBlockedServices = true
		}

		// Renamed service IDs
		for i, s := range c.Filtering.BlockedServices {
			if s == "epicgames" {
				c.Filtering.BlockedServices[i] = "epic_games"
			}
		}

		// Engines added in 2.0
		if c.Filtering.SafeSearch.Enabled {
			c.Filtering.SafeSearch.Pixabay = true
		}
		c.Filtering.Parental.BlockViolence = c.Filtering.Parental.BlockAdult

		c.DNS.CacheOptimistic = true
	}

	c.Schema = SchemaVersion
	return true
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// normalize fills missing IDs, categories and invalid values. Safe to call
// repeatedly.
func (c *Config) normalize() {
	if c.DNS.UpstreamMode == "" {
		c.DNS.UpstreamMode = UpstreamLoadBalance
	}
	if c.DNS.UpstreamTimeout <= 0 {
		c.DNS.UpstreamTimeout = 5
	}
	if c.DNS.BlockingMode == "" {
		c.DNS.BlockingMode = BlockingDefault
	}
	if c.DNS.BlockedResponseTTL <= 0 {
		c.DNS.BlockedResponseTTL = 10
	}
	if c.DNS.CacheSize <= 0 {
		c.DNS.CacheSize = 10000
	}
	if c.Stats.RetentionDays <= 0 {
		c.Stats.RetentionDays = 7
	}
	if c.QueryLog.MaxEntries <= 0 {
		c.QueryLog.MaxEntries = 10000
	}
	if len(c.Filtering.Parental.Schedule) != 7 {
		c.Filtering.Parental.Schedule = DefaultSchedule()
	}

	// Default list categories
	catByURL := make(map[string]string, len(cnsLists))
	for _, l := range cnsLists {
		catByURL[CNSListURL(l.file)] = l.category
	}

	seen := make(map[string]bool)
	for i := range c.Filtering.BlockLists {
		bl := &c.Filtering.BlockLists[i]
		if bl.Type == "" {
			bl.Type = "url"
		}
		if bl.Category == "" {
			if cat, ok := catByURL[bl.URL]; ok {
				bl.Category = cat
			} else {
				bl.Category = "other"
			}
		}
		if bl.ID == "" || seen[bl.ID] {
			bl.ID = uniqueID(ListID(bl.URL), seen)
		}
		seen[bl.ID] = true
	}
	for i := range c.Filtering.WhiteLists {
		wl := &c.Filtering.WhiteLists[i]
		if wl.Type == "" {
			wl.Type = "url"
		}
		if wl.ID == "" || seen[wl.ID] {
			wl.ID = uniqueID(ListID("allow:"+wl.URL), seen)
		}
		seen[wl.ID] = true
	}
	for i := range c.Filtering.DNSRewrites {
		rw := &c.Filtering.DNSRewrites[i]
		if rw.ID == "" || seen[rw.ID] {
			rw.ID = uniqueID(NewID(), seen)
		}
		seen[rw.ID] = true
	}
	for i := range c.Clients {
		cl := &c.Clients[i]
		if cl.ID == "" || seen[cl.ID] {
			cl.ID = uniqueID(NewID(), seen)
		}
		seen[cl.ID] = true
	}

	// Never write JSON nulls for lists the UI iterates over
	if c.Filtering.WhiteLists == nil {
		c.Filtering.WhiteLists = []WhiteListConfig{}
	}
	if c.Filtering.BlockLists == nil {
		c.Filtering.BlockLists = []BlockListConfig{}
	}
	if c.Filtering.CustomRules == nil {
		c.Filtering.CustomRules = []string{}
	}
	if c.Filtering.BlockedServices == nil {
		c.Filtering.BlockedServices = []string{}
	}
	if c.Filtering.DNSRewrites == nil {
		c.Filtering.DNSRewrites = []DNSRewrite{}
	}
	if c.Clients == nil {
		c.Clients = []ClientConfig{}
	}
	if c.DHCP.StaticLeases == nil {
		c.DHCP.StaticLeases = []StaticLease{}
	}
	if c.DNS.DomainServers == nil {
		c.DNS.DomainServers = []DomainServer{}
	}
	texts := []*[]string{
		&c.DNS.Upstreams, &c.DNS.BootstrapDNS, &c.DNS.FallbackServers,
		&c.Access.AllowedClients, &c.Access.DisallowedClients, &c.Access.BlockedHosts,
	}
	for i := range c.Clients {
		cl := &c.Clients[i]
		texts = append(texts, &cl.IDs, &cl.BlockedServices, &cl.Upstreams)
	}
	for i := range c.DNS.DomainServers {
		d := &c.DNS.DomainServers[i]
		texts = append(texts, &d.Domains, &d.Upstreams)
	}
	for _, list := range texts {
		if *list == nil {
			*list = []string{}
		}
	}
}

func uniqueID(base string, seen map[string]bool) string {
	id := base
	for n := 2; seen[id]; n++ {
		id = fmt.Sprintf("%s-%d", base, n)
	}
	return id
}

// Read runs fn while holding the read lock. fn must not retain references.
func (c *Config) Read(fn func(*Config)) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	fn(c)
}

// Snapshot returns a deep copy of the configuration that callers may read
// freely without locking.
func (c *Config) Snapshot() *Config {
	c.mu.RLock()
	data, err := json.Marshal(c)
	c.mu.RUnlock()
	cp := DefaultConfig()
	if err == nil {
		cp.Filtering.Parental.Schedule = nil
		cp.Filtering.BlockLists = nil
		_ = json.Unmarshal(data, cp)
	}
	return cp
}

// Save writes configuration to disk atomically
func (c *Config) Save() error {
	c.mu.RLock()
	data, err := json.MarshalIndent(c, "", "  ")
	c.mu.RUnlock()
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	return writeConfigFile(data)
}

// updateMu serializes writers so concurrent read-modify-write cycles
// (Update / UpdateE) can never lose each other's changes.
var updateMu sync.Mutex

// Update modifies the config and persists it
func (c *Config) Update(fn func(*Config)) error {
	return c.update(func(draft *Config) error {
		fn(draft)
		return nil
	})
}

// UpdateE lets the modifier validate and reject a change. The Auth section is
// owned by the auth manager and is never changed here.
func (c *Config) UpdateE(fn func(*Config) error) error {
	return c.update(func(draft *Config) error {
		account := draft.Auth
		if err := fn(draft); err != nil {
			return err
		}
		draft.Auth = account
		return nil
	})
}

// update lets fn work on a deep copy, which becomes the live config only when
// it is safely on the disk. So neither a rejected change nor a full disk can
// leave the program with settings that differ from the file.
func (c *Config) update(fn func(*Config) error) error {
	updateMu.Lock()
	defer updateMu.Unlock()

	draft := c.Snapshot()
	if err := fn(draft); err != nil {
		return err
	}
	draft.normalize()
	if err := draft.Save(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.assign(draft)
	return nil
}

// assign takes over all sections of another config
func (c *Config) assign(d *Config) {
	c.Schema = d.Schema
	c.DNS = d.DNS
	c.Web = d.Web
	c.Filtering = d.Filtering
	c.DHCP = d.DHCP
	c.Clients = d.Clients
	c.Access = d.Access
	c.Auth = d.Auth
	c.Stats = d.Stats
	c.QueryLog = d.QueryLog
	c.System = d.System
}

var writeMu sync.Mutex

// writeConfigFile writes via a temp file + rename so the config is never
// left half-written, and keeps the previous version as config.json.bak.
func writeConfigFile(data []byte) error {
	writeMu.Lock()
	defer writeMu.Unlock()

	dir := filepath.Dir(configPath)
	err := os.MkdirAll(dir, 0755)
	if err == nil {
		if prev, err := os.ReadFile(configPath); err == nil && len(prev) > 0 && json.Valid(prev) {
			_ = os.WriteFile(configPath+".bak", prev, 0600)
		}
		err = WriteFileAtomic(configPath, data, 0600)
	}
	if err != nil {
		return fmt.Errorf("cannot save the settings in %s: %w", dir, fileError(err))
	}
	return nil
}

// fileError leaves out the name of the file, which is often a temporary one
func fileError(err error) error {
	var path *fs.PathError
	var link *os.LinkError
	switch {
	case errors.As(err, &path):
		return path.Err
	case errors.As(err, &link):
		return link.Err
	}
	return err
}

// WriteFileAtomic writes data to a temporary file in the same directory and
// renames it over path.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, perm)
	if err := rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

// rename replaces a file. On Windows that fails while a virus scanner or the
// search index reads the old one, which takes a moment.
func rename(from, to string) error {
	err := os.Rename(from, to)
	if runtime.GOOS != "windows" {
		return err
	}
	for wait := 5 * time.Millisecond; err != nil && wait < 500*time.Millisecond; wait *= 2 {
		time.Sleep(wait)
		err = os.Rename(from, to)
	}
	return err
}
