package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"golang.org/x/net/publicsuffix"
)

// whoisResult describes the registration of a domain. A very young domain is
// a strong sign of phishing, which is why its age is shown prominently.
type whoisResult struct {
	Domain      string   `json:"domain"`
	Registered  bool     `json:"registered"`
	Registrar   string   `json:"registrar,omitempty"`
	Created     string   `json:"created,omitempty"` // RFC 3339
	Updated     string   `json:"updated,omitempty"`
	Expires     string   `json:"expires,omitempty"`
	AgeDays     int      `json:"age_days,omitempty"`
	Status      []string `json:"status"`
	Nameservers []string `json:"nameservers"`
	DNSSEC      bool     `json:"dnssec"`
	Source      string   `json:"source"` // rdap | whois
	Raw         string   `json:"raw,omitempty"`
}

func (s *Server) whois(w http.ResponseWriter, r *http.Request) {
	name := filtering.NormalizeQueryDomain(r.URL.Query().Get("domain"))
	if !config.IsValidHostname(name) || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		fail(w, badRequest("enter a domain name like example.com"))
		return
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		fail(w, badRequest(name+" is not a registrable domain"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	client := s.httpClient(12 * time.Second)
	defer client.CloseIdleConnections()
	res, rdapErr := rdapLookup(ctx, client, "https://rdap.org/domain/", domain)
	if rdapErr != nil {
		// Many country registries (.ru, .su, …) only offer classic WHOIS
		dialer := &net.Dialer{Timeout: 8 * time.Second, Resolver: netutil.BootstrapResolver(s.cfg.Snapshot().DNS.BootstrapDNS)}
		res, err = whoisLookup(ctx, dialer, domain)
		if err != nil {
			writeErrorCode(w, http.StatusBadGateway, "lookup_failed",
				fmt.Sprintf("no registration data for %s (%v)", domain, netutil.ExplainNetError(err)))
			return
		}
	}
	res.Domain = domain
	if t, err := time.Parse(time.RFC3339, res.Created); err == nil {
		res.AgeDays = int(time.Since(t).Hours() / 24)
	}
	if res.Status == nil {
		res.Status = []string{}
	}
	if res.Nameservers == nil {
		res.Nameservers = []string{}
	}
	ok(w, res)
}

// ---------------------------------------------------------------------
// RDAP (RFC 9083)
// ---------------------------------------------------------------------

type rdapEntity struct {
	Roles  []string          `json:"roles"`
	Handle string            `json:"handle"`
	VCard  []json.RawMessage `json:"vcardArray"`
}

type rdapDomain struct {
	Status []string `json:"status"`
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Nameservers []struct {
		Name string `json:"ldhName"`
	} `json:"nameservers"`
	Entities  []rdapEntity `json:"entities"`
	SecureDNS struct {
		Signed bool `json:"delegationSigned"`
	} `json:"secureDNS"`
}

func rdapLookup(ctx context.Context, client *http.Client, base, domain string) (*whoisResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+url.PathEscape(domain), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound && resp.Request.URL.Host != req.URL.Host {
		// The registry itself (not the redirector) does not know the domain
		return &whoisResult{Source: "rdap"}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("RDAP: %s", resp.Status)
	}
	var d rdapDomain
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("RDAP: %w", err)
	}
	res := &whoisResult{Registered: true, Source: "rdap", Status: d.Status, DNSSEC: d.SecureDNS.Signed}
	for _, e := range d.Events {
		switch e.Action {
		case "registration":
			res.Created = normalizeDate(e.Date)
		case "last changed":
			res.Updated = normalizeDate(e.Date)
		case "expiration":
			res.Expires = normalizeDate(e.Date)
		}
	}
	for _, ns := range d.Nameservers {
		res.Nameservers = append(res.Nameservers, strings.ToLower(ns.Name))
	}
	for _, e := range d.Entities {
		for _, role := range e.Roles {
			if role == "registrar" {
				res.Registrar = vcardName(e.VCard)
				if res.Registrar == "" {
					res.Registrar = e.Handle
				}
			}
		}
	}
	return res, nil
}

// vcardName extracts the formatted name of a jCard:
// ["vcard", [["fn", {}, "text", "Example Registrar"], …]]
func vcardName(card []json.RawMessage) string {
	if len(card) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if json.Unmarshal(card[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		var key, val string
		if len(p) >= 4 && json.Unmarshal(p[0], &key) == nil && key == "fn" && json.Unmarshal(p[3], &val) == nil {
			return val
		}
	}
	return ""
}

// ---------------------------------------------------------------------
// WHOIS (RFC 3912)
// ---------------------------------------------------------------------

type dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

const maxWhoisSize = 256 << 10

func whoisQuery(ctx context.Context, d dialer, server, query string) (string, error) {
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, "43"))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline := time.Now().Add(10 * time.Second)
	if t, ok := ctx.Deadline(); ok && t.Before(deadline) {
		deadline = t
	}
	_ = conn.SetDeadline(deadline)
	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxWhoisSize))
	if err != nil && len(data) == 0 {
		return "", err
	}
	return strings.ToValidUTF8(string(data), "?"), nil
}

func whoisLookup(ctx context.Context, d dialer, domain string) (*whoisResult, error) {
	tld := domain[strings.LastIndexByte(domain, '.')+1:]
	ref, err := whoisQuery(ctx, d, "whois.iana.org", tld)
	if err != nil {
		return nil, err
	}
	server := ""
	for _, kv := range whoisFields(ref) {
		if (kv[0] == "refer" || kv[0] == "whois") && config.IsValidHostname(kv[1]) {
			server = strings.ToLower(kv[1])
			break
		}
	}
	if server == "" {
		return nil, errors.New("the registry of ." + tld + " does not offer WHOIS")
	}
	text, err := whoisQuery(ctx, d, server, domain)
	if err != nil {
		return nil, err
	}
	return parseWhois(text), nil
}

// whoisFields returns the "key: value" lines with lower-case keys
func whoisFields(text string) [][2]string {
	var out [][2]string
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(nil, maxWhoisSize)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '%' || line[0] == '#' {
			continue
		}
		key, val, found := strings.Cut(line, ":")
		if val = strings.TrimSpace(val); found && val != "" {
			out = append(out, [2]string{strings.ToLower(strings.TrimSpace(key)), val})
		}
	}
	return out
}

var whoisNotFound = regexp.MustCompile(`(?i)\b(no match|not found|no entries found|no data found|nothing found|no object found|status:\s*(free|available)|is free|domain not registered)\b`)

func parseWhois(text string) *whoisResult {
	res := &whoisResult{Source: "whois", Raw: strings.TrimSpace(text)}
	set := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	for _, kv := range whoisFields(text) {
		v := kv[1]
		switch kv[0] {
		case "registrar", "registrar name", "sponsoring registrar":
			set(&res.Registrar, v)
		case "creation date", "created", "created on", "registered", "registered on", "registration time", "domain registration date":
			set(&res.Created, normalizeDate(v))
		case "updated date", "last updated", "last modified", "changed", "modified", "last-update":
			set(&res.Updated, normalizeDate(v))
		case "registry expiry date", "registrar registration expiration date", "expiry date", "expires", "expires on", "paid-till", "expiration time", "expire", "expiration date":
			set(&res.Expires, normalizeDate(v))
		case "name server", "nserver", "nameserver", "nameservers", "name servers":
			ns := strings.ToLower(strings.TrimSuffix(strings.Fields(v)[0], "."))
			res.Nameservers = appendUnique(res.Nameservers, ns)
		case "domain status", "state", "status":
			for _, st := range strings.Split(v, ",") {
				if f := strings.Fields(st); len(f) > 0 {
					res.Status = appendUnique(res.Status, f[0])
				}
			}
		case "dnssec":
			res.DNSSEC = strings.HasPrefix(strings.ToLower(v), "signed")
		}
	}
	res.Registered = res.Created != "" || res.Registrar != "" || len(res.Nameservers) > 0
	if !res.Registered && !whoisNotFound.MatchString(text) {
		// Unknown format: show the raw answer instead of a wrong conclusion
		res.Registered = len(res.Raw) > 200
	}
	return res
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

var dateLayouts = []string{
	time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02",
	"2006.01.02 15:04:05", "2006.01.02", "02.01.2006 15:04:05", "02.01.2006", "02-Jan-2006", "2006/01/02",
	"20060102", "January 2 2006", "2 January 2006", "Mon Jan 2 15:04:05 2006", "02/01/2006",
}

// normalizeDate converts the many date formats of registries to RFC 3339
func normalizeDate(v string) string {
	v = strings.TrimSpace(v)
	for _, suffix := range []string{" UTC", " (UTC)", " GMT"} {
		v = strings.TrimSuffix(v, suffix)
	}
	for _, layout := range dateLayouts {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	// "2024-01-15 (YYYY-MM-DD)" and similar: try the first word
	if f := strings.Fields(v); len(f) > 1 {
		for _, layout := range dateLayouts {
			if t, err := time.Parse(layout, f[0]); err == nil {
				return t.UTC().Format(time.RFC3339)
			}
		}
	}
	return ""
}
