package filtering

import (
	"embed"
	"encoding/json"
	"log"
	"sort"
	"strings"
	"sync"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
)

// Built-in data: a catalog of well-known filter lists and the blockable
// services. Both are generated from the AdGuard HostlistsRegistry
// (https://github.com/AdguardTeam/HostlistsRegistry, GPL-3.0; the lists
// themselves belong to their respective authors).
//
//go:embed data/catalog.json data/services.json
var dataFS embed.FS

// CatalogEntry is a well-known filter list that can be added with one click
type CatalogEntry struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	URL         string   `json:"url"`
	Homepage    string   `json:"homepage"`
	Category    string   `json:"category"` // general | security | regional | other
	Languages   []string `json:"languages"`
	Problematic bool     `json:"problematic"` // known to break popular sites
	Source      string   `json:"source"`
}

// Service is a blockable internet service (YouTube, TikTok, Steam, …)
type Service struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Group   string   `json:"group"`
	Rules   []string `json:"rules"`
	IconSVG string   `json:"icon_svg"`
}

var (
	dataOnce     sync.Once
	catalog      []CatalogEntry
	services     []Service
	serviceIndex map[string]int
)

func loadData() {
	dataOnce.Do(func() {
		if b, err := dataFS.ReadFile("data/catalog.json"); err == nil {
			if err := json.Unmarshal(b, &catalog); err != nil {
				log.Printf("[Filter] Bad embedded catalog: %v", err)
			}
		}
		if b, err := dataFS.ReadFile("data/services.json"); err == nil {
			if err := json.Unmarshal(b, &services); err != nil {
				log.Printf("[Filter] Bad embedded services: %v", err)
			}
		}
		sort.SliceStable(services, func(i, j int) bool {
			return strings.ToLower(services[i].Name) < strings.ToLower(services[j].Name)
		})
		serviceIndex = make(map[string]int, len(services))
		for i, s := range services {
			serviceIndex[s.ID] = i
		}
	})
}

// Catalog returns the built-in catalog of filter lists
func Catalog() []CatalogEntry {
	loadData()
	return catalog
}

// RecommendedList is the community list offered by the setup assistant
const RecommendedList = "agh-1" // AdGuard DNS filter

// AdServers belong to big ad networks. Every list that is made to block ads in
// general knows most of them.
var AdServers = []string{
	"pagead2.googlesyndication.com", "static.criteo.net", "ads.pubmatic.com", "securepubads.g.doubleclick.net",
	"googleads.g.doubleclick.net", "widgets.outbrain.com", "trc.taboola.com", "an.yandex.ru",
}

// Recommended lists rarely break web sites and cover the most common needs
var Recommended = map[string]bool{
	RecommendedList: true,
	"agh-27":        true, // OISD Big
	"agh-34":        true, // HaGeZi's Normal
	"agh-44":        true, // HaGeZi's Threat Intelligence Feeds
}

// CatalogByID returns a catalog entry
func CatalogByID(id string) (CatalogEntry, bool) {
	for _, c := range Catalog() {
		if c.ID == id {
			return c, true
		}
	}
	return CatalogEntry{}, false
}

// Services returns all blockable services sorted by name
func Services() []Service {
	loadData()
	return services
}

// ServiceByID returns a service by its identifier
func ServiceByID(id string) (*Service, bool) {
	loadData()
	if i, ok := serviceIndex[id]; ok {
		return &services[i], true
	}
	return nil, false
}

// ServiceGroups lists the service groups in display order
var ServiceGroups = []string{
	"social_network", "messenger", "streaming", "gaming", "ai",
	"shopping", "dating", "gambling", "hosting", "software", "privacy", "cdn",
}

// ---------------------------------------------------------------------
// Parental control categories
// ---------------------------------------------------------------------

// ParentalCategory describes what one parental-control switch blocks
type ParentalCategory struct {
	ID            string
	Name          string
	Lists         []ListSource // downloaded filter lists
	ServiceGroups []string     // whole service groups
	Services      []string     // individual services
	Domains       []string     // built-in domains
}

func cnsSource(name, file string) ListSource {
	u := config.CNSListURL(file)
	return ListSource{ID: config.ListID(u), Name: name, URL: u}
}

func catalogSource(id string) ListSource {
	if c, ok := CatalogByID(id); ok {
		return ListSource{ID: config.ListID(c.URL), Name: c.Name, URL: c.URL}
	}
	return ListSource{}
}

var (
	parentalOnce sync.Once
	parentalCats []ParentalCategory
)

// ParentalCategories returns the parental-control categories
func ParentalCategories() []ParentalCategory {
	parentalOnce.Do(func() {
		parentalCats = []ParentalCategory{
			{
				ID: "adult", Name: "Adult content",
				Lists: []ListSource{
					cnsSource("CNS SOWA - NSFW", "nsfw_blacklist.txt"),
					cnsSource("CNS SOWA - Pornography", "pornographical_blacklist.txt"),
					cnsSource("CNS SOWA - Adult (18+)", "teenager_blacklist.txt"),
					cnsSource("CNS SOWA - AI NSFW", "ai_blacklist.txt"),
					cnsSource("CNS SOWA - NSFW Search Engines", "search_engine_blacklist.txt"),
					catalogSource("hagezi-nsfw"),
				},
				Services: []string{"onlyfans"},
				Domains: []string{
					"pornhub.com", "xvideos.com", "xhamster.com", "xnxx.com", "redtube.com",
					"youporn.com", "tube8.com", "spankbang.com", "chaturbate.com", "livejasmin.com",
					"stripchat.com", "onlyfans.com", "fansly.com", "manyvids.com", "bongacams.com",
					"cam4.com", "camsoda.com", "myfreecams.com", "flirt4free.com", "brazzers.com",
					"realitykings.com", "bangbros.com", "pornhubpremium.com", "ixxx.com",
					"hqporner.com", "eporner.com", "tnaflix.com", "drtuber.com", "txxx.com",
					"thumbzilla.com", "beeg.com", "porn.com", "4tube.com", "sunporno.com",
					"sexvid.xxx", "fuq.com", "porntube.com", "rule34.xxx", "e-hentai.org",
					"nhentai.net", "hanime.tv",
				},
			},
			{
				ID: "gambling", Name: "Gambling",
				Lists: []ListSource{
					cnsSource("CNS SOWA - Gambling", "gambling_blacklist.txt"),
					catalogSource("hagezi-gambling-mini"),
				},
				ServiceGroups: []string{"gambling"},
				Domains: []string{
					"bet365.com", "888sport.com", "888casino.com", "888poker.com", "pokerstars.com",
					"betfair.com", "williamhill.com", "unibet.com", "bwin.com", "ladbrokes.com",
					"paddypower.com", "betway.com", "draftkings.com", "fanduel.com", "1xbet.com",
					"parimatch.com", "stake.com", "betano.com", "vulkanbet.com", "mostbet.com",
					"1win.com", "fonbet.ru", "fon.bet", "marathonbet.com", "leon.ru",
					"melbet.com", "betwinner.com", "22bet.com", "joycasino.com", "vulkanvegas.com",
					"casino.com", "jackpotcity.com", "spinpalace.com", "winline.ru", "ligastavok.ru",
					"betcity.ru", "olimp.bet", "pari.ru", "baltbet.ru",
				},
			},
			{
				ID: "dating", Name: "Dating",
				Lists: []ListSource{
					cnsSource("CNS SOWA - Dating", "dating_blacklist.txt"),
					catalogSource("agh-57"),
				},
				ServiceGroups: []string{"dating"},
				Domains: []string{
					"tinder.com", "badoo.com", "match.com", "okcupid.com", "bumble.com",
					"hinge.co", "pof.com", "zoosk.com", "happn.com", "meetic.com", "lovoo.com",
					"mamba.ru", "loveplanet.ru", "dating.com", "eharmony.com", "elitesingles.com",
					"silversingles.com", "ourtime.com", "grindr.com", "her.app", "taimi.com",
					"feeld.co", "teamo.ru", "topface.com", "fotostrana.ru",
				},
			},
			{
				ID: "drugs", Name: "Drugs & alcohol",
				Lists: []ListSource{
					cnsSource("CNS SOWA - Alcohol", "alcohol%20_blacklist.txt"),
				},
				Domains: []string{
					"leafly.com", "weedmaps.com", "erowid.org", "hightimes.com", "420science.com",
					"rollitup.org", "grasscity.com", "drugs-forum.com", "bluelight.org",
					"shroomery.org", "seedsman.com", "ilovegrowingmarijuana.com",
				},
			},
			{
				ID: "violence", Name: "Violence & extremism",
				Lists: []ListSource{
					cnsSource("CNS SOWA - Gore", "gore_blacklist.txt"),
					cnsSource("CNS SOWA - Maniac Content", "maniac_blacklist.txt"),
					cnsSource("CNS SOWA - Extremism", "extremism_blacklist.txt"),
				},
				Domains: []string{
					"theync.com", "kaotic.com", "goregrish.com", "crazyshit.com",
					"documentingreality.com", "watchpeopledie.tv", "seegore.com",
				},
			},
			{
				ID: "social", Name: "Social networks",
				Lists: []ListSource{
					cnsSource("CNS SOWA - Dangerous Social Media", "social_media_blacklist.txt"),
					cnsSource("CNS SOWA - Hidden Social Media", "under_find_social_media_blacklist.txt"),
				},
				ServiceGroups: []string{"social_network"},
			},
			{
				ID: "gaming", Name: "Online games",
				ServiceGroups: []string{"gaming"},
				Domains: []string{
					"poki.com", "crazygames.com", "miniclip.com", "friv.com", "y8.com",
					"kongregate.com", "armorgames.com", "itch.io", "gamejolt.com", "agame.com",
					"addictinggames.com", "newgrounds.com", "silvergames.com",
				},
			},
			{
				ID: "video", Name: "Video & streaming",
				Lists: []ListSource{
					cnsSource("CNS SOWA - Dangerous Video", "video_blacklist.txt"),
				},
				Services: []string{
					"youtube", "tiktok", "twitch", "netflix", "disneyplus", "hulu", "hbomax",
					"amazon_streaming", "apple_streaming", "paramountplus", "peacock_tv",
					"crunchyroll", "dailymotion", "vimeo", "bilibili", "iqiyi", "rakuten_viki",
					"pluto_tv", "discoveryplus", "bigo_live", "nebula", "globoplay", "voot", "yy",
				},
				Domains: []string{
					"rutube.ru", "vkvideo.ru", "kinopoisk.ru", "ivi.ru", "okko.tv", "start.ru",
					"more.tv", "wink.ru", "premier.one", "kion.ru", "nicovideo.jp", "vidio.com",
					"kick.com", "rumble.com",
				},
			},
			{
				ID: "bypass", Name: "VPN, proxy & DNS bypass",
				Lists: []ListSource{
					catalogSource("agh-52"),
				},
				Services: []string{"icloud_private_relay"},
			},
		}
		// Drop sources that are missing from the catalog
		for i := range parentalCats {
			lists := parentalCats[i].Lists[:0]
			for _, l := range parentalCats[i].Lists {
				if l.URL != "" {
					lists = append(lists, l)
				}
			}
			parentalCats[i].Lists = lists
		}
	})
	return parentalCats
}

// SafeBrowsingFeeds are the threat-intelligence lists used by Safe Browsing
// (malware, phishing and scam domains). They are downloaded only when Safe
// Browsing is enabled globally or for a client.
func SafeBrowsingFeeds() []ListSource {
	var out []ListSource
	for _, id := range []string{"agh-11", "agh-30", "agh-18", "agh-12", "agh-10"} {
		if s := catalogSource(id); s.URL != "" {
			out = append(out, s)
		}
	}
	return out
}
