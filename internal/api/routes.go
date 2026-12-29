package api

import (
	"net/http"
	"strings"
)

// routes registers every endpoint
func (s *Server) routes() {
	m := s.mux

	// Authentication
	m.Handle("/api/auth/status", methods{"GET": s.authStatus})
	m.Handle("/api/auth/setup", methods{"POST": s.authSetup})
	m.Handle("/api/auth/login", methods{"POST": s.authLogin})
	m.Handle("/api/auth/logout", methods{"POST": s.authLogout})
	m.Handle("/api/auth/password", methods{"POST": s.authPassword})
	m.Handle("/api/auth/username", methods{"POST": s.authUsername})
	m.Handle("/api/auth/sessions", methods{"GET": s.authSessions, "DELETE": s.authRevoke})

	m.Handle("/api/setup/preset", methods{"POST": s.setupPreset})

	// Overview
	m.Handle("/api/status", methods{"GET": s.status})
	m.Handle("/api/health", methods{"GET": s.health})
	m.Handle("/api/protection", methods{"POST": s.protection})
	m.Handle("/api/system/info", methods{"GET": s.systemInfo})
	m.Handle("/api/system/update", methods{"GET": s.updateCheck})
	m.Handle("/api/system/log", methods{"GET": s.systemLog})
	m.Handle("/api/system/service", methods{"POST": s.toService})

	// Statistics and query log
	m.Handle("/api/stats", methods{"GET": s.statsSummary})
	m.Handle("/api/stats/reset", methods{"POST": s.statsReset})
	m.Handle("/api/stats/export", methods{"GET": s.statsExport})
	m.Handle("/api/querylog", methods{"GET": s.queryLog})
	m.Handle("/api/querylog/clear", methods{"POST": s.queryLogClear})
	m.Handle("/api/querylog/export", methods{"GET": s.queryLogExport})

	// Filtering
	m.Handle("/api/filtering", methods{"GET": s.filteringGet})
	m.Handle("/api/filtering/settings", methods{"PUT": s.filteringSettings})
	m.Handle("/api/filtering/lists", methods{"POST": s.listAdd, "PUT": s.listsToggle})
	m.Handle("/api/filtering/lists/", methods{"PUT": s.listUpdate, "DELETE": s.listDelete})
	m.Handle("/api/filtering/refresh", methods{"POST": s.listRefresh})
	m.Handle("/api/filtering/catalog", methods{"GET": s.catalog})
	m.Handle("/api/filtering/rules", methods{"GET": s.rulesGet, "PUT": s.rulesPut})
	m.Handle("/api/filtering/quick", methods{"POST": s.quickRule})
	m.Handle("/api/filtering/check", methods{"GET": s.checkDomain})
	m.Handle("/api/safesearch", methods{"GET": s.safeSearchGet, "PUT": s.inTurn(s.safeSearchPut)})
	m.Handle("/api/parental", methods{"GET": s.parentalGet, "PUT": s.inTurn(s.parentalPut)})
	m.Handle("/api/services", methods{"GET": s.servicesGet, "PUT": s.servicesPut})
	m.Handle("/api/rewrites", methods{"GET": s.rewritesGet, "POST": s.rewriteAdd})
	m.Handle("/api/rewrites/", methods{"PUT": s.rewriteUpdate, "DELETE": s.rewriteDelete})

	// Clients
	m.Handle("/api/clients", methods{"GET": s.clientsGet, "POST": s.clientAdd})
	m.Handle("/api/clients/pause", methods{"POST": s.clientPause})
	m.Handle("/api/clients/", methods{"PUT": s.clientUpdate, "DELETE": s.clientDelete})

	// DNS
	m.Handle("/api/dns", methods{"GET": s.dnsGet, "PUT": s.inTurn(s.dnsPut)})
	m.Handle("/api/dns/test-upstreams", methods{"POST": s.dnsTestUpstreams})
	m.Handle("/api/dns/lookup", methods{"GET": s.dnsLookup})
	m.Handle("/api/dns/cache/clear", methods{"POST": s.dnsCacheClear})
	m.Handle("/api/access", methods{"GET": s.accessGet, "PUT": s.inTurn(s.accessPut)})
	m.Handle("/api/tls/check", methods{"POST": s.tlsCheck})
	m.Handle("/api/tls/self-signed", methods{"POST": s.tlsSelfSigned})

	// DHCP
	m.Handle("/api/dhcp", methods{"GET": s.dhcpGet, "PUT": s.inTurn(s.dhcpPut)})
	m.Handle("/api/dhcp/check", methods{"POST": s.dhcpCheck})
	m.Handle("/api/dhcp/static", methods{"POST": s.dhcpStaticAdd, "DELETE": s.dhcpStaticDelete})

	// Settings
	m.Handle("/api/settings", methods{"GET": s.settingsGet, "PUT": s.inTurn(s.settingsPut)})
	m.Handle("/api/settings/web", methods{"PUT": s.inTurn(s.settingsWeb)})
	m.Handle("/api/config/backup", methods{"GET": s.backup})
	m.Handle("/api/config/restore", methods{"POST": s.inTurn(s.restore)})

	// Tools
	m.Handle("/api/tools/whois", methods{"GET": s.whois})

	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeErrorCode(w, http.StatusNotFound, "not_found", "unknown API endpoint")
	})
	m.HandleFunc("/", s.serveStatic)
}

// pathID returns the last path segment ("/api/clients/abc" → "abc")
func pathID(r *http.Request, prefix string) string {
	return strings.Trim(strings.TrimPrefix(r.URL.Path, prefix), "/")
}
