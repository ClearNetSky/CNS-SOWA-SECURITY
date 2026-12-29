package api

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestParseWhois(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       whoisResult
	}{
		{"generic", "   Domain Name: EXAMPLE.COM\r\n   Registrar: Example Registrar, Inc.\r\n   Updated Date: 2026-08-14T07:01:34Z\r\n" +
			"   Creation Date: 1995-08-14T04:00:00Z\r\n   Registry Expiry Date: 2027-08-13T04:00:00Z\r\n" +
			"   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited\r\n" +
			"   Name Server: A.IANA-SERVERS.NET\r\n   Name Server: B.IANA-SERVERS.NET\r\n   DNSSEC: signedDelegation\r\n",
			whoisResult{Registered: true, Registrar: "Example Registrar, Inc.", Created: "1995-08-14T04:00:00Z", Updated: "2026-08-14T07:01:34Z",
				Expires: "2027-08-13T04:00:00Z", Status: []string{"clientDeleteProhibited"}, Nameservers: []string{"a.iana-servers.net", "b.iana-servers.net"}, DNSSEC: true}},
		{"russian", "% TCI Whois Service.\n\ndomain:        EXAMPLE.RU\nnserver:       ns1.example.ru. 192.0.2.1, 2001:db8::1\nnserver:       ns2.example.ru.\n" +
			"state:         REGISTERED, DELEGATED, VERIFIED\norg:           Example LLC\nregistrar:     RU-CENTER-RU\ncreated:       1997-09-23T09:45:07Z\n" +
			"paid-till:     2027-09-30T21:00:00Z\nsource:        TCI\n",
			whoisResult{Registered: true, Registrar: "RU-CENTER-RU", Created: "1997-09-23T09:45:07Z", Expires: "2027-09-30T21:00:00Z",
				Status: []string{"REGISTERED", "DELEGATED", "VERIFIED"}, Nameservers: []string{"ns1.example.ru", "ns2.example.ru"}}},
		{"dates of other countries", "Domain name: example.test\nRegistered on: 02-Jan-2006\nExpiry date: 15.03.2030\nLast updated: 2024-01-15 (YYYY-MM-DD)\n",
			whoisResult{Registered: true, Created: "2006-01-02T00:00:00Z", Expires: "2030-03-15T00:00:00Z", Updated: "2024-01-15T00:00:00Z"}},
		{"free", "No match for \"NOSUCH.COM\".\n>>> Last update of whois database: 2026-12-28T10:00:00Z <<<\n", whoisResult{}},
		{"free in Russia", "No entries found for the selected source(s).\n\nLast updated on 2026-12-28T10:00:00Z\n", whoisResult{}},
		{"nothing", "", whoisResult{}},
	} {
		got := parseWhois(c.text)
		if got.Registered != c.want.Registered || got.Registrar != c.want.Registrar || got.Created != c.want.Created || got.Updated != c.want.Updated ||
			got.Expires != c.want.Expires || !slices.Equal(got.Status, c.want.Status) || !slices.Equal(got.Nameservers, c.want.Nameservers) || got.DNSSEC != c.want.DNSSEC {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, *got, c.want)
		}
	}
	// An unknown format: the text is shown, but nobody is told that the
	// domain is free
	if got := parseWhois(strings.Repeat("Etwas ganz anderes\n", 20)); !got.Registered || got.Raw == "" {
		t.Errorf("unknown format: %+v", got)
	}
}

// registries answers like the WHOIS servers of the world
type registries map[string]string

func (r registries) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		query, _ := bufio.NewReader(server).ReadString('\n')
		host, _, _ := net.SplitHostPort(addr)
		fmt.Fprint(server, r[host+" "+strings.TrimSpace(query)])
	}()
	return client, nil
}

func TestWhoisLookup(t *testing.T) {
	world := registries{
		"whois.iana.org test":         "% IANA WHOIS server\n\nrefer:        whois.nic.test\n\ndomain:       TEST\n",
		"whois.iana.org none":         "domain:       NONE\nstatus:       ACTIVE\n",
		"whois.nic.test example.test": "Registrar: Test Registrar\nCreated: 2020-05-01\n",
	}
	res, err := whoisLookup(context.Background(), world, "example.test")
	if err != nil || res.Registrar != "Test Registrar" || res.Created != "2020-05-01T00:00:00Z" || res.Source != "whois" {
		t.Errorf("got %+v, %v", res, err)
	}
	if _, err := whoisLookup(context.Background(), world, "example.none"); err == nil || err.Error() != "the registry of .none does not offer WHOIS" {
		t.Errorf("registry without WHOIS: %v", err)
	}
}

func TestRDAPLookup(t *testing.T) {
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/domain/example.com":
			fmt.Fprint(w, `{"status":["client delete prohibited"],
				"events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"},{"eventAction":"expiration","eventDate":"2027-08-13T04:00:00Z"},{"eventAction":"last changed","eventDate":"2026-08-14T07:01:34Z"}],
				"nameservers":[{"ldhName":"A.IANA-SERVERS.NET"}],"secureDNS":{"delegationSigned":true},
				"entities":[{"roles":["abuse"],"handle":"1"},{"roles":["registrar"],"handle":"376","vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Registrar"]]]}]}`)
		case "/domain/broken.com":
			fmt.Fprint(w, "<html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer registry.Close()
	// rdap.org only knows which registry is responsible
	directory := httptest.NewServer(http.RedirectHandler("", http.StatusFound))
	defer directory.Close()
	directory.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".unknown") {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, registry.URL+r.URL.Path, http.StatusFound)
	})
	lookup := func(domain string) (*whoisResult, error) {
		return rdapLookup(context.Background(), http.DefaultClient, directory.URL+"/domain/", domain)
	}

	res, err := lookup("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Registered || res.Registrar != "Example Registrar" || res.Created != "1995-08-14T04:00:00Z" || res.Expires != "2027-08-13T04:00:00Z" ||
		res.Updated != "2026-08-14T07:01:34Z" || !res.DNSSEC || !slices.Equal(res.Nameservers, []string{"a.iana-servers.net"}) {
		t.Errorf("got %+v", *res)
	}
	if res, err := lookup("free.com"); err != nil || res.Registered {
		t.Errorf("a free domain: %+v, %v", res, err)
	}
	for _, domain := range []string{"broken.com", "example.unknown"} {
		if res, err := lookup(domain); err == nil {
			t.Errorf("%s: got %+v", domain, res)
		}
	}
}
