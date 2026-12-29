package filtering

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"regexp/syntax"
	"strings"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

// ParseOptions tune the parser for a source type
type ParseOptions struct {
	// Custom enables user-friendly extras: full URLs are reduced to their
	// host, "www." rules also cover the bare domain and hosts lines with a
	// real IP become DNS rewrites.
	Custom bool
	// AllowAll turns every rule into an exception (allowlists)
	AllowAll bool
}

type ruleKind uint8

const (
	kindDomain  ruleKind = iota
	kindPattern          // name with '*'
	kindRegex
	kindNet   // address or network in the answer
	kindHosts // own address for a name
)

// parsedRule is one rule produced by the parser
type parsedRule struct {
	kind      ruleKind
	value     string   // domain, glob or a text that every match of re contains
	raw       string   // the line
	except    []string // names a pattern does not apply to
	allow     bool
	important bool
	exact     bool
	net       netip.Prefix
	ip        net.IP
	re        *regexp.Regexp
}

// isComment reports whether a line without spaces around it is empty or a
// comment
func isComment(line string) bool {
	return line == "" || line[0] == '!' || line[0] == '#' || line[0] == '['
}

// CountRules returns the number of lines that are not empty or comments
func CountRules(lines []string) int {
	n := 0
	for _, line := range lines {
		if !isComment(strings.TrimSpace(line)) {
			n++
		}
	}
	return n
}

// ValidRule reports whether a line of the user's own rules has an effect.
// Comments and empty lines are valid too.
func ValidRule(line string) bool {
	_, ok := parseLine(nil, line, ParseOptions{Custom: true})
	return ok
}

// parseLine parses a single line and appends its rules (usually one) to dst.
// ok=false marks an unsupported or invalid rule; comments and blank lines
// return ok=true.
//
// Supported syntax (a practical subset of AdGuard DNS / hosts / plain lists):
//
//	||example.com^         example.com and all subdomains
//	example.com            same (plain domain lists)
//	0.0.0.0 example.com    hosts files (also 127.0.0.1, ::, ::1)
//	*.example.com          same as ||example.com^
//	|example.com^          exactly example.com
//	://example.com^        same
//	||ads*.example.com^    wildcard within labels
//	example.*              any TLD (and subdomains)
//	||prefix.              domains starting with "prefix."
//	-ads1.                 domains with this text anywhere
//	/regex/                regular expression on the domain
//	203.0.113.7            all sites at this address (also 203.0.113.0/24)
//	@@...                  exception (allow) rule
//	...$important          wins over exceptions
//	...$denyallow=a.com|b  not for these domains and what is below them
//	...$badfilter          disables the same rule in this source
//
// Rules with other modifiers ($client, $dnstype, $third-party, …) are
// conditional and are skipped rather than applied too broadly.
func parseLine(dst []parsedRule, line string, opts ParseOptions) (rules []parsedRule, ok bool) {
	line = strings.TrimSpace(line)
	if isComment(line) {
		return dst, true
	}
	if strings.IndexByte(line, '#') >= 0 {
		// Rules for parts of a page work only in a browser
		for _, mark := range []string{"##", "#@#", "#$#", "#%#", "#?#"} {
			if strings.Contains(line, mark) {
				return dst, false
			}
		}
	}

	r := parsedRule{raw: line}
	if strings.HasPrefix(line, "@@") {
		r.allow = true
		line = line[2:]
	}

	if strings.HasPrefix(line, "/") {
		return parseRegex(dst, r, line)
	}

	// Inline comments in hosts/plain formats ("domain # comment")
	if i := strings.IndexByte(line, '#'); i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
		line = strings.TrimSpace(line[:i])
	}

	if strings.IndexByte(line, ' ') >= 0 || strings.IndexByte(line, '\t') >= 0 {
		return parseHosts(dst, r, line, opts)
	}

	if i := strings.LastIndexByte(line, '$'); i >= 0 {
		if !r.parseModifiers(line[i+1:]) {
			return dst, false
		}
		line = line[:i]
	}

	// Full URLs in custom rules: keep only the host
	if opts.Custom && strings.Contains(line, "://") {
		if u, err := url.Parse(line); err == nil && u.Host != "" {
			line = u.Hostname()
		}
	}

	anchored := false
	switch {
	case strings.HasPrefix(line, "||"):
		line = line[2:]
		anchored = true
	case strings.HasPrefix(line, "|"):
		line = line[1:]
		anchored, r.exact = true, true
	case strings.HasPrefix(line, "://"): // the start of the name in a URL
		line = line[3:]
		anchored, r.exact = true, true
	}
	open := line
	line = strings.TrimSuffix(strings.TrimSuffix(line, "|"), "^")
	ended := line != open // the name stops here

	n, isNet := parseNet(line)
	if opts.Custom && !isNet {
		// Users often paste "example.com/" or "example.com:443"
		if i := strings.IndexByte(line, '/'); i > 0 {
			line = line[:i]
		}
		if i := strings.LastIndexByte(line, ':'); i > 0 && !strings.Contains(line[:i], ":") {
			line = line[:i]
		}
		n, isNet = parseNet(line)
	}
	if isNet {
		if !usableNet(n, opts.Custom) {
			return dst, false
		}
		r.kind, r.net = kindNet, n
		return append(dst, r), true
	}

	if !anchored && isPiece(line) {
		if line = "*" + line; !ended {
			line += "*"
		}
	} else {
		if anchored && !r.exact && !ended && strings.HasSuffix(line, ".") {
			line += "*"
		}
		line = strings.TrimSuffix(line, ".")
		if !anchored {
			line = strings.TrimPrefix(line, ".")
		}
		// "*.example.com" is equivalent to "||example.com^"
		for !r.exact && strings.HasPrefix(line, "*.") {
			line = line[2:]
		}
	}
	if line, ok = config.ASCIIDomain(strings.ToLower(line)); !ok {
		return dst, false
	}

	if strings.IndexByte(line, '*') >= 0 {
		if !validGlob(line) {
			return dst, false
		}
		r.kind, r.value = kindPattern, line
		return append(dst, r), true
	}

	if !validName(line) {
		return dst, false
	}
	// A bare label ("com", "ru") would block a whole TLD: only accept it
	// when written explicitly in adblock syntax (||com^).
	if !anchored && strings.IndexByte(line, '.') < 0 {
		return dst, false
	}
	r.kind, r.value = kindDomain, line
	if r.except != nil {
		r.kind = kindPattern // the table for simple names has no place for that
	}
	dst = append(dst, r)
	// Custom rules: "www.example.com" should block the whole site. An
	// exception covers "example.com" too, but not everything below it.
	if opts.Custom && !r.exact && strings.HasPrefix(line, "www.") && strings.Count(line, ".") >= 2 {
		r.value, r.exact = line[4:], r.allow
		dst = append(dst, r)
	}
	return dst, true
}

// isPiece reports whether a rule without anchors is a part of names, like
// "-ads1." or "*outlet.", and not a complete name
func isPiece(s string) bool {
	if len(strings.Trim(s, "*.-")) < 2 {
		return false
	}
	first, last := s[0], s[len(s)-1]
	return first == '-' || last == '-' || last == '.' && (first == '.' || strings.Contains(s, "*"))
}

// parseHosts parses "<ip> <name> [name…]". Blocking addresses block the names,
// others are answers for them (only in the user's own rules).
func parseHosts(dst []parsedRule, r parsedRule, line string, opts ParseOptions) ([]parsedRule, bool) {
	first, rest := cutField(line)
	ip, err := netip.ParseAddr(first)
	if err != nil {
		return dst, false
	}
	ip = ip.Unmap()
	r.kind = kindHosts
	if nowhere(ip) {
		r.kind = kindDomain
	} else if opts.Custom {
		r.ip = ip.AsSlice()
	} else {
		return dst, true
	}
	for rest != "" {
		var name string
		if name, rest = cutField(rest); name[0] == '#' {
			break
		}
		if name, ok := normalizeDomain(name); ok && !ignoredHosts[name] {
			r.value = name
			r.exact = strings.IndexByte(name, '.') < 0 // a computer, not a whole TLD
			dst = append(dst, r)
		}
	}
	return dst, true
}

// cutField splits off the first word
func cutField(s string) (word, rest string) {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			return s[:i], strings.TrimLeft(s[i:], " \t")
		}
	}
	return s, ""
}

// ignoredHosts are part of every hosts file
var ignoredHosts = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "local": true,
	"broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true,
	"ip6-localnet": true, "ip6-mcastprefix": true, "ip6-allnodes": true,
	"ip6-allrouters": true, "ip6-allhosts": true,
}

// parseRegex parses "/expression/" and "/expression/$modifiers"
func parseRegex(dst []parsedRule, r parsedRule, line string) (rules []parsedRule, ok bool) {
	end := strings.LastIndexByte(line, '/')
	if end <= 1 {
		return dst, false
	}
	expr, rest := line[1:end], line[end+1:]
	if rest != "" {
		if rest[0] != '$' {
			return dst, false
		}
		if !r.parseModifiers(rest[1:]) || r.except != nil {
			return dst, false
		}
	}
	if expr != strings.ToLower(expr) {
		expr = "(?i)" + expr // names are always compared in lowercase
	}
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return dst, false
	}
	// (The expression is copied, it would keep the whole list in memory.)
	if r.re, err = regexp.Compile(strings.Clone(expr)); err != nil {
		return dst, false
	}
	r.kind, r.value = kindRegex, requiredText(tree)
	if strings.ContainsAny(r.value, "/:?=&%@ ") {
		return dst, false // about addresses of pages, cannot match a name
	}
	return append(dst, r), true
}

// requiredText returns the longest text that is part of everything a regular
// expression can match, or "" if there is none
func requiredText(re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpLiteral:
		return strings.ToLower(string(re.Rune))
	case syntax.OpCapture, syntax.OpPlus:
		return requiredText(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredText(re.Sub[0])
		}
	case syntax.OpConcat:
		best := ""
		for _, sub := range re.Sub {
			if s := requiredText(sub); len(s) > len(best) {
				best = s
			}
		}
		return best
	}
	return ""
}

// parseModifiers interprets a modifier list. false means the rule is
// conditional or browser-only and must be skipped.
func (r *parsedRule) parseModifiers(mods string) bool {
	if mods == "" {
		return true
	}
	for m := range strings.SplitSeq(mods, ",") {
		m = strings.TrimSpace(m)
		switch {
		case m == "important":
			r.important = true
		case strings.HasPrefix(m, "denyallow="):
			for name := range strings.SplitSeq(strings.ToLower(m[len("denyallow="):]), "|") {
				if !validGlob(name) {
					return false
				}
				r.except = append(r.except, strings.Clone(name))
			}
		case (m == "all" || m == "document" || m == "doc") && !r.allow:
			// The whole site is meant. (An exception for a document turns the
			// filter off on its pages, that is something else.)
		case strings.HasPrefix(m, "dnsrewrite="):
			if !blockingAnswer(m[len("dnsrewrite="):]) {
				return false
			}
		default:
			// $client, $ctag, $dnstype, $third-party, $domain … and
			// $badfilter, see AddText
			return false
		}
	}
	return true
}

// blockPages only tell the visitor that a site is blocked
var blockPages = map[string]bool{
	"ad-block.dns.adguard.com": true, "standard-block.dns.adguard.com": true, "family-block.dns.adguard.com": true,
}

// blockingAnswer reports whether the answer of a "$dnsrewrite" modifier has the
// same effect as blocking: there is nothing, an address that leads nowhere or a
// block page. It looks like "example.com" or "NOERROR;CNAME;example.com".
func blockingAnswer(rewrite string) bool {
	answer, data, _ := strings.Cut(strings.ToLower(rewrite), ";")
	switch answer {
	case "nxdomain", "refused":
		return true
	case "noerror":
		if strings.Trim(data, ";") == "" {
			return true
		}
		_, answer, _ = strings.Cut(data, ";")
	}
	if blockPages[answer] {
		return true
	}
	ip, err := netip.ParseAddr(answer)
	return err == nil && nowhere(ip.Unmap())
}

// nowhere reports whether an address in a list stands for blocking
func nowhere(ip netip.Addr) bool { return ip.IsUnspecified() || ip.IsLoopback() }

// badfilterKey returns the rule (in lowercase) that a "$badfilter" line
// disables, "" for other lines
func badfilterKey(line string) string {
	rule, modifiers, found := cutLast(strings.TrimSpace(line), "$")
	if !found || !strings.Contains(modifiers, "badfilter") {
		return ""
	}
	var others []string
	badfilter := false
	for m := range strings.SplitSeq(modifiers, ",") {
		if strings.TrimSpace(m) == "badfilter" {
			badfilter = true
		} else {
			others = append(others, m)
		}
	}
	if !badfilter {
		return ""
	}
	if len(others) > 0 {
		rule += "$" + strings.Join(others, ",")
	}
	return strings.ToLower(rule)
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

// parseNet understands an address or a network
func parseNet(s string) (netip.Prefix, bool) {
	if s == "" {
		return netip.Prefix{}, false
	}
	// Names do not end with a number, and only IPv6 addresses have several ':'
	if last := s[len(s)-1]; (last < '0' || last > '9') && strings.Count(s, ":") < 2 {
		return netip.Prefix{}, false
	}
	if n, err := netip.ParsePrefix(s); err == nil {
		return n.Masked(), true
	}
	ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil || ip.Zone() != "" {
		return netip.Prefix{}, false
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), true
}

// usableNet refuses networks so big that they can only be a mistake. Lists,
// which come from strangers, have no say about addresses at home.
func usableNet(n netip.Prefix, custom bool) bool {
	ip := n.Addr()
	if ip.IsUnspecified() || ip.Is4() && n.Bits() < 8 || ip.Is6() && n.Bits() < 16 {
		return false
	}
	return custom || ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// validGlob checks a lowercase name with '*'
func validGlob(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !nameByte(c) && c != '.' && c != '*' {
			return false
		}
	}
	return strings.Trim(s, "*.") != ""
}

// validName checks a lowercase domain name
func validName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	dot := true // the previous character, a name must not start with a dot
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			if dot {
				return false
			}
			dot = true
		} else if dot = false; !nameByte(s[i]) {
			return false
		}
	}
	return true
}

func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// normalizeDomain converts a domain name to the form used for matching. IP
// addresses are no names.
func normalizeDomain(s string) (string, bool) {
	s, ok := config.ASCIIDomain(strings.ToLower(strings.TrimSuffix(s, ".")))
	if !ok || !validName(s) {
		return "", false
	}
	if _, isNet := parseNet(s); isNet {
		return "", false
	}
	return s, true
}

// NormalizeQueryDomain converts user input (domain, URL, IDN) to the
// lowercase ASCII form used for matching.
func NormalizeQueryDomain(input string) string {
	s := strings.TrimSpace(input)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Hostname()
		}
	} else if i := strings.IndexAny(s, "/?#"); i > 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return config.CleanDomain(s)
}
