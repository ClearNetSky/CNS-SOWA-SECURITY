package filtering

import (
	"strings"
	"sync"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

// Safe search is enforced the way the search engines document it for
// networks: their host names are answered with a CNAME to a special
// "safe" host that always serves filtered results.

// Safe search engines
const (
	EngineGoogle     = "google"
	EngineBing       = "bing"
	EngineYandex     = "yandex"
	EngineDuckDuckGo = "duckduckgo"
	EngineYouTube    = "youtube"
	EngineEcosia     = "ecosia"
	EngineBrave      = "brave"
	EnginePixabay    = "pixabay"
)

// SafeSearchEngines lists the supported engines in display order
var SafeSearchEngines = []string{
	EngineGoogle, EngineBing, EngineYandex, EngineDuckDuckGo,
	EngineYouTube, EngineEcosia, EngineBrave, EnginePixabay,
}

const (
	googleSafe      = "forcesafesearch.google.com"
	bingSafe        = "strict.bing.com"
	yandexSafe      = "familysearch.yandex.ru"
	duckSafe        = "safe.duckduckgo.com"
	youtubeModerate = "restrictmoderate.youtube.com"
	youtubeStrict   = "restrict.youtube.com"
	ecosiaSafe      = "strict-safe-search.ecosia.org"
	braveSafe       = "safesearch.brave.com"
	pixabaySafe     = "safesearch.pixabay.com"
)

// googleDomains are Google's country domains (google.com/supported_domains)
var googleDomains = strings.Fields(`
google.com google.ad google.ae google.com.af google.com.ag google.al google.am
google.co.ao google.com.ar google.as google.at google.com.au google.az google.ba
google.com.bd google.be google.bf google.bg google.com.bh google.bi google.bj
google.com.bn google.com.bo google.com.br google.bs google.bt google.co.bw
google.by google.com.bz google.ca google.cd google.cf google.cg google.ch
google.ci google.co.ck google.cl google.cm google.cn google.com.co google.co.cr
google.com.cu google.cv google.com.cy google.cz google.de google.dj google.dk
google.dm google.com.do google.dz google.com.ec google.ee google.com.eg
google.es google.com.et google.fi google.com.fj google.fm google.fr google.ga
google.ge google.gg google.com.gh google.com.gi google.gl google.gm google.gr
google.com.gt google.gy google.com.hk google.hn google.hr google.ht google.hu
google.co.id google.ie google.co.il google.im google.co.in google.iq google.is
google.it google.je google.com.jm google.jo google.co.jp google.co.ke
google.com.kh google.ki google.kg google.co.kr google.com.kw google.kz
google.la google.com.lb google.li google.lk google.co.ls google.lt google.lu
google.lv google.com.ly google.co.ma google.md google.me google.mg google.mk
google.ml google.com.mm google.mn google.com.mt google.mu google.mv google.mw
google.com.mx google.com.my google.co.mz google.com.na google.com.ng
google.com.ni google.ne google.nl google.no google.com.np google.nr google.nu
google.co.nz google.com.om google.com.pa google.com.pe google.com.pg
google.com.ph google.com.pk google.pl google.pn google.com.pr google.ps
google.pt google.com.py google.com.qa google.ro google.ru google.rw
google.com.sa google.com.sb google.sc google.se google.com.sg google.sh
google.si google.sk google.com.sl google.sn google.so google.sm google.sr
google.st google.com.sv google.td google.tg google.co.th google.com.tj
google.tl google.tm google.tn google.to google.com.tr google.tt google.com.tw
google.co.tz google.com.ua google.co.ug google.co.uk google.com.uy google.co.uz
google.com.vc google.co.ve google.co.vi google.com.vn google.vu google.ws
google.rs google.co.za google.co.zm google.co.zw google.cat
`)

var yandexDomains = strings.Fields(`
yandex.ru yandex.com yandex.by yandex.kz yandex.uz yandex.ua yandex.com.tr
yandex.az yandex.com.am yandex.com.ge yandex.co.il yandex.kg yandex.lt
yandex.lv yandex.md yandex.tj yandex.tm yandex.ee yandex.fr ya.ru
`)

// safeSearchHosts returns the host → safe host table of one engine
func safeSearchHosts(engine string, strict bool) map[string]string {
	m := make(map[string]string)
	switch engine {
	case EngineGoogle:
		for _, d := range googleDomains {
			m[d] = googleSafe
			m["www."+d] = googleSafe
		}
	case EngineBing:
		m["www.bing.com"] = bingSafe
	case EngineYandex:
		for _, d := range yandexDomains {
			m[d] = yandexSafe
			m["www."+d] = yandexSafe
		}
	case EngineDuckDuckGo:
		for _, d := range []string{"duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com"} {
			m[d] = duckSafe
		}
	case EngineYouTube:
		target := youtubeModerate
		if strict {
			target = youtubeStrict
		}
		for _, d := range []string{"www.youtube.com", "m.youtube.com", "youtubei.googleapis.com",
			"youtube.googleapis.com", "www.youtube-nocookie.com"} {
			m[d] = target
		}
	case EngineEcosia:
		m["www.ecosia.org"] = ecosiaSafe
	case EngineBrave:
		m["search.brave.com"] = braveSafe
	case EnginePixabay:
		m["pixabay.com"] = pixabaySafe
		m["www.pixabay.com"] = pixabaySafe
	}
	return m
}

// SafeSearchTable maps search engine host names to their safe hosts.
// Tables are immutable and shared between profiles with equal settings.
type SafeSearchTable struct {
	hosts map[string]string
}

// Lookup returns the safe host for domain
func (t *SafeSearchTable) Lookup(domain string) (string, bool) {
	if t == nil {
		return "", false
	}
	s, ok := t.hosts[domain]
	return s, ok
}

// Len returns the number of rewritten host names
func (t *SafeSearchTable) Len() int {
	if t == nil {
		return 0
	}
	return len(t.hosts)
}

var (
	ssCacheMu sync.Mutex
	ssCache   = map[uint16]*SafeSearchTable{}
)

// safeSearchTable returns the (cached) table for a set of engines. strict
// selects the strict YouTube restriction level used by parental control.
func safeSearchTable(engines map[string]bool, strict bool) *SafeSearchTable {
	var key uint16
	for i, e := range SafeSearchEngines {
		if engines[e] {
			key |= 1 << i
		}
	}
	if key == 0 {
		return nil
	}
	if strict {
		key |= 1 << 15
	}
	ssCacheMu.Lock()
	defer ssCacheMu.Unlock()
	if t, ok := ssCache[key]; ok {
		return t
	}
	t := &SafeSearchTable{hosts: make(map[string]string)}
	for _, e := range SafeSearchEngines {
		if engines[e] {
			for k, v := range safeSearchHosts(e, strict) {
				t.hosts[k] = v
			}
		}
	}
	ssCache[key] = t
	return t
}

// enginesFromConfig returns the engines selected in the settings
func enginesFromConfig(c config.SafeSearchConfig) map[string]bool {
	return map[string]bool{
		EngineGoogle:     c.Google,
		EngineBing:       c.Bing,
		EngineYandex:     c.Yandex,
		EngineDuckDuckGo: c.DuckDuckGo,
		EngineYouTube:    c.YouTube,
		EngineEcosia:     c.Ecosia,
		EngineBrave:      c.Brave,
		EnginePixabay:    c.Pixabay,
	}
}

// allEngines enables every engine (parental control "force safe search")
func allEngines() map[string]bool {
	m := make(map[string]bool, len(SafeSearchEngines))
	for _, e := range SafeSearchEngines {
		m[e] = true
	}
	return m
}
