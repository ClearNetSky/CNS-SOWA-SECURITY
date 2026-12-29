package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func load(t *testing.T, content string) (*Config, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if content != "" {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c, path
}

func stored(t *testing.T, path string) *Config {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c := new(Config)
	if err := json.Unmarshal(data, c); err != nil {
		t.Fatal(err)
	}
	return c
}

// What a 1.5 installation leaves on the disk
const version1 = `{
  "dns": {"bind_host": "0.0.0.0", "port": 53, "upstreams": ["https://dns.example/dns-query"]},
  "filtering": {
    "enabled": true, "safe_browsing": true,
    "safe_search": {"enabled": true, "google": true},
    "parental": {"enabled": true, "block_adult": true, "schedule_enabled": true,
      "schedule_from": "06:30", "schedule_to": "20:00", "weekend_from": "09:00", "weekend_to": "22:00"},
    "blocklists": [
      {"name": "Mine", "url": "https://lists.example/a.txt", "enabled": true},
      {"name": "Mine again", "url": "https://lists.example/a.txt", "enabled": false}],
    "custom_rules": ["||ads.example^"],
    "blocked_services": ["epicgames", "tiktok"],
    "dns_rewrites": [{"domain": "nas.home", "answer": "192.168.1.5"}]
  },
  "clients": [{"name": "Tablet", "ids": ["192.168.1.20"], "use_global_config": true, "parental_control": true}],
  "auth": {"username": "admin", "password_hash": "abc"}
}`

func TestMigration(t *testing.T) {
	c, path := load(t, version1)
	f := c.Filtering

	if c.Schema != SchemaVersion || stored(t, path).Schema != SchemaVersion {
		t.Errorf("schema is %d, in the file %d", c.Schema, stored(t, path).Schema)
	}
	if len(f.Parental.Schedule) != 7 {
		t.Fatalf("schedule has %d days", len(f.Parental.Schedule))
	}
	if got, want := f.Parental.Schedule[0], (DaySchedule{Enabled: true, From: "06:30", To: "20:00"}); got != want {
		t.Errorf("Monday is %+v, want %+v", got, want)
	}
	if got, want := f.Parental.Schedule[6], (DaySchedule{Enabled: true, From: "09:00", To: "22:00"}); got != want {
		t.Errorf("Sunday is %+v, want %+v", got, want)
	}
	if want := []string{"epic_games", "tiktok"}; !reflect.DeepEqual(f.BlockedServices, want) {
		t.Errorf("services are %v, want %v", f.BlockedServices, want)
	}
	if len(f.BlockLists) != 2 || f.BlockLists[0].ID == "" || f.BlockLists[0].ID == f.BlockLists[1].ID {
		t.Errorf("lists need different IDs: %+v", f.BlockLists)
	}
	if len(f.CustomRules) != 1 || len(f.DNSRewrites) != 1 || f.DNSRewrites[0].ID == "" {
		t.Errorf("rules %v, rewrites %+v", f.CustomRules, f.DNSRewrites)
	}
	if len(c.Clients) != 1 {
		t.Fatalf("clients: %+v", c.Clients)
	}
	if cl := c.Clients[0]; cl.UseGlobalConfig || !cl.ParentalControl || !cl.SafeBrowsing || !cl.UseGlobalBlockedServices {
		t.Errorf("the settings of the device were not kept: %+v", cl)
	}
	if c.Auth.Username != "admin" || c.Auth.PasswordHash != "abc" {
		t.Errorf("account is %+v", c.Auth)
	}
	// Nothing changes any more the second time
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := text(t, c), text(t, again); a != b {
		t.Errorf("loading again gives something else:\n%s\n%s", a, b)
	}
	// The old file stays available, however often the settings change
	for i := 0; i < 3; i++ {
		if err := again.Update(func(c *Config) { c.DNS.Port++ }); err != nil {
			t.Fatal(err)
		}
	}
	old, err := os.ReadFile(path + ".v1")
	if err != nil || string(old) != version1 {
		t.Errorf("no copy of the old file: %v", err)
	}
}

func text(t *testing.T, c *Config) string {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestFirstStart(t *testing.T) {
	c, path := load(t, "")
	if err := c.DNS.Validate(); err != nil {
		t.Errorf("the default settings are not valid: %v", err)
	}
	if got := text(t, stored(t, path)); strings.Contains(got, "null") {
		t.Errorf("the file contains empty values: %s", got)
	}
}

func TestDamagedFile(t *testing.T) {
	c, path := load(t, "")
	for _, name := range []string{"first", "second"} {
		if err := c.Update(func(c *Config) { c.Auth.Username = name }); err != nil {
			t.Fatal(err)
		}
	}
	// A power cut can leave an empty or a half-written file
	for _, broken := range []string{"", `{"dns": {"port": 5`} {
		if err := os.WriteFile(path, []byte(broken), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatalf("%q: %v", broken, err)
		}
		if c.Auth.Username != "first" {
			t.Errorf("%q: restored the user %q", broken, c.Auth.Username)
		}
	}
	// Saving must not replace the good copy with the damaged file
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Update(func(c *Config) { c.Auth.Username = "third" }); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, path+".bak").Auth.Username; got != "first" {
		t.Errorf("the copy now belongs to %q", got)
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".bak"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("a damaged file without a copy must be reported, not replaced")
	}
}

func TestUpdate(t *testing.T) {
	c, path := load(t, "")
	refused := errors.New("no")
	err := c.UpdateE(func(c *Config) error {
		c.DNS.Port = 5353
		c.Filtering.CustomRules = append(c.Filtering.CustomRules, "||a.example^")
		return refused
	})
	if err != refused || c.DNS.Port != 53 || len(c.Filtering.CustomRules) != 0 {
		t.Errorf("a refused change was applied: %v, port %d", err, c.DNS.Port)
	}
	// Settings and account are separate
	err = c.UpdateE(func(c *Config) error {
		c.DNS.Port = 5353
		c.Auth.PasswordHash = "from a backup"
		return nil
	})
	if err != nil || c.DNS.Port != 5353 || stored(t, path).DNS.Port != 5353 {
		t.Errorf("the change was not made: %v, port %d", err, c.DNS.Port)
	}
	if c.Auth.PasswordHash != "" || stored(t, path).Auth.PasswordHash != "" {
		t.Error("the account was changed")
	}

	// Changes made at the same time must not get lost
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			err := c.UpdateE(func(c *Config) error {
				c.Filtering.CustomRules = append(c.Filtering.CustomRules, fmt.Sprintf("||%d.example^", i))
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := len(stored(t, path).Filtering.CustomRules); n != 20 {
		t.Errorf("%d of 20 rules arrived", n)
	}
}

// When the disk is full, the program must go on with the settings of the file
func TestUpdateThatCannotBeSaved(t *testing.T) {
	c, path := load(t, "")
	before := text(t, c)
	// The folder is gone and something else has its name
	dir := filepath.Dir(path)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateE(func(c *Config) error { c.DNS.Port = 5353; return nil }); err == nil {
		t.Error("no error although nothing was saved")
	}
	if err := c.Update(func(c *Config) { c.Auth.PasswordHash = "x" }); err == nil {
		t.Error("no error although nothing was saved")
	}
	if got := text(t, c); got != before {
		t.Errorf("the settings changed:\n%s\n%s", before, got)
	}
}

// Every section has to be taken over, also those that are added later
func TestAssign(t *testing.T) {
	src, dst := new(Config), new(Config)
	v := reflect.ValueOf(src).Elem()
	for i := range v.NumField() {
		if f := v.Field(i); f.CanSet() {
			fill(f)
		}
	}
	dst.assign(src)
	if a, b := text(t, src), text(t, dst); a != b {
		t.Errorf("not everything was taken over:\n%s\n%s", a, b)
	}
}

// fill gives a value other than zero to everything
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			fill(v.Field(i))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(7)
	default:
		panic("unexpected type " + v.Type().String())
	}
}

func TestSnapshotIsIndependent(t *testing.T) {
	c, _ := load(t, version1)
	before := text(t, c)
	s := c.Snapshot()
	s.Filtering.BlockLists[0].Name = "changed"
	s.Filtering.Parental.Schedule[0].From = "00:00"
	s.Clients[0].IDs[0] = "10.0.0.1"
	if text(t, c) != before {
		t.Error("a copy shares its values with the original")
	}
}

func TestDomains(t *testing.T) {
	for in, want := range map[string]string{
		" Example.COM. ":      "example.com",
		"пример.рф":           "xn--e1afmkfd.xn--p1ai",
		"*.Пример.РФ":         "*.xn--e1afmkfd.xn--p1ai",
		"shop.müller.example": "shop.xn--mller-kva.example",
		"例え。jp":               "xn--r8jz45g.jp",
		"_dmarc.пример.рф":    "_dmarc.xn--e1afmkfd.xn--p1ai",
	} {
		got := CleanDomain(in)
		if got != want {
			t.Errorf("%q becomes %q, want %q", in, got, want)
		}
		if !IsValidDomainPattern(got) {
			t.Errorf("%q is refused", got)
		}
	}
	for _, in := range []string{"", ".", "a..b", "при мер.рф", "exa mple.com", "-a.com", "a_b-.com", "http://a.com", strings.Repeat("a", 64) + ".com"} {
		if IsValidDomainPattern(CleanDomain(in)) {
			t.Errorf("%q is accepted", in)
		}
	}
}

func TestRewrites(t *testing.T) {
	for _, c := range []struct{ domain, answer, wantDomain, wantAnswer string }{
		{"NAS.Home.", " 192.168.1.5 ", "nas.home", "192.168.1.5"},
		{"*.дом.рф", "Сервер.дом.рф", "*.xn--d1aqf.xn--p1ai", "xn--b1afb6bcb.xn--d1aqf.xn--p1ai"},
		{"v6.home", "fd00::5", "v6.home", "fd00::5"},
	} {
		r := DNSRewrite{Domain: c.domain, Answer: c.answer}
		if err := r.Validate(); err != nil {
			t.Errorf("%s → %s: %v", c.domain, c.answer, err)
		} else if r.Domain != c.wantDomain || r.Answer != c.wantAnswer {
			t.Errorf("%s → %s becomes %s → %s", c.domain, c.answer, r.Domain, r.Answer)
		}
	}
	for _, c := range [][2]string{{"", "1.2.3.4"}, {"a b", "1.2.3.4"}, {"a.example", ""}, {"a.example", "A.example."}, {"a.example", "1.2.3.4 5"}} {
		r := DNSRewrite{Domain: c[0], Answer: c[1]}
		if r.Validate() == nil {
			t.Errorf("%q → %q is accepted", c[0], c[1])
		}
	}
}

func TestParseUpstream(t *testing.T) {
	for in, want := range map[string]ParsedUpstream{
		"1.1.1.1":                      {Kind: UpstreamUDP, Host: "1.1.1.1", Port: "53"},
		" udp://1.1.1.1:5353 ":         {Kind: UpstreamUDP, Host: "1.1.1.1", Port: "5353"},
		"2606:4700::1111":              {Kind: UpstreamUDP, Host: "2606:4700::1111", Port: "53"},
		"[2606:4700::1111]:54":         {Kind: UpstreamUDP, Host: "2606:4700::1111", Port: "54"},
		"tcp://9.9.9.9":                {Kind: UpstreamTCP, Host: "9.9.9.9", Port: "53"},
		"tls://dns.example":            {Kind: UpstreamDoT, Host: "dns.example", Port: "853"},
		"TLS://dns.example:8853":       {Kind: UpstreamDoT, Host: "dns.example", Port: "8853"},
		"https://dns.example":          {Kind: UpstreamDoH, Host: "dns.example", Port: "443", URL: "https://dns.example/dns-query"},
		"https://[2606:4700::1]:444/q": {Kind: UpstreamDoH, Host: "2606:4700::1", Port: "444", URL: "https://[2606:4700::1]:444/q"},
	} {
		got, err := ParseUpstream(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"", "dns.example", "tcp://dns.example", "1.1.1.1:0", "1.1.1.1:99999", "1.1.1", "tls://", "tls://a b",
		"https://", "https://dns.example:0/", "https://dns.example:99999/", "sdns://AQ", "quic://dns.example", "ftp://1.1.1.1",
	} {
		if got, err := ParseUpstream(in); err == nil {
			t.Errorf("%q is accepted: %+v", in, got)
		}
	}
}

func TestDNSSettings(t *testing.T) {
	for name, c := range map[string]struct {
		field  string
		change func(*DNSConfig)
	}{
		"no servers":       {"upstreams", func(d *DNSConfig) { d.Upstreams, d.FallbackServers = nil, nil }},
		"port":             {"port", func(d *DNSConfig) { d.Port = 70000 }},
		"address":          {"bind_host", func(d *DNSConfig) { d.BindHost = "localhost" }},
		"bootstrap":        {"bootstrap_dns", func(d *DNSConfig) { d.BootstrapDNS = []string{"tls://dns.example"} }},
		"cache":            {"cache_size", func(d *DNSConfig) { d.CacheSize = 0 }},
		"ttl":              {"cache_ttl_min", func(d *DNSConfig) { d.CacheTTLMin, d.CacheTTLMax = 60, 30 }},
		"blocking":         {"blocking_mode", func(d *DNSConfig) { d.BlockingMode = "x" }},
		"blocking address": {"blocking_ipv4", func(d *DNSConfig) { d.BlockingMode, d.BlockingIPv4 = BlockingCustomIP, "::1" }},
		"certificate":      {"doh_cert", func(d *DNSConfig) { d.DOHEnabled = true }},
		"router":           {"local_router", func(d *DNSConfig) { d.LocalRouter = "router" }},
		"domain server":    {"domain_servers", func(d *DNSConfig) { d.DomainServers = []DomainServer{{Domains: []string{"corp"}}} }},
	} {
		d := DefaultConfig().DNS
		c.change(&d)
		var invalid *ValidationError
		if err := d.Validate(); !errors.As(err, &invalid) || invalid.Field != c.field {
			t.Errorf("%s: %v", name, err)
		}
	}
	d := DefaultConfig().DNS
	d.LocalRouter = " 192.168.1.1 "
	d.DomainServers = []DomainServer{{Domains: []string{"*.Corp.example.", " .lan", "", "Дом.рф"}, Upstreams: []string{" 10.0.0.1 ", ""}}}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	want := DomainServer{Domains: []string{"corp.example", "lan", "xn--d1aqf.xn--p1ai"}, Upstreams: []string{"10.0.0.1"}}
	if !reflect.DeepEqual(d.DomainServers[0], want) || d.LocalRouter != "192.168.1.1" {
		t.Errorf("got %+v and %q", d.DomainServers[0], d.LocalRouter)
	}
}

func TestDHCPSettings(t *testing.T) {
	good := DHCPConfig{Enabled: true, GatewayIP: "192.168.1.1", SubnetMask: "255.255.255.0", RangeStart: "192.168.1.100", RangeEnd: "192.168.1.200", LeaseDuration: 3600}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*DHCPConfig){
		"gateway":          func(d *DHCPConfig) { d.GatewayIP = "" },
		"mask":             func(d *DHCPConfig) { d.SubnetMask = "255.0.255.0" },
		"other network":    func(d *DHCPConfig) { d.RangeStart = "192.168.2.100" },
		"reversed":         func(d *DHCPConfig) { d.RangeStart, d.RangeEnd = d.RangeEnd, d.RangeStart },
		"duration":         func(d *DHCPConfig) { d.LeaseDuration = 5 },
		"reservation":      func(d *DHCPConfig) { d.StaticLeases = []StaticLease{{MAC: "x", IP: "192.168.1.5"}} },
		"reserved address": func(d *DHCPConfig) { d.StaticLeases = []StaticLease{{MAC: "02:00:00:00:00:01", IP: "fd00::1"}} },
	} {
		d := good
		change(&d)
		if d.Validate() == nil {
			t.Errorf("%s: accepted %+v", name, d)
		}
	}
}

func TestParseHHMM(t *testing.T) {
	for in, want := range map[string]int{"00:00": 0, "07:05": 425, "24:00": 1440, "24:01": -1, "7": -1, "7:60": -1, "-1:00": -1, "a:b": -1, "": -1, "1:2:3": -1} {
		if got := ParseHHMM(in); got != want {
			t.Errorf("%q is %d, want %d", in, got, want)
		}
	}
}
