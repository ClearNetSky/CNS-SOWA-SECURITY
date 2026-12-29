package api

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/filtering"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/netutil"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/stats"
)

// clientView is a configured client with its activity
type clientView struct {
	config.ClientConfig
	Host     string `json:"host,omitempty"` // name in the home network
	LastSeen int64  `json:"last_seen,omitempty"`
	Queries  int64  `json:"queries"`
	Blocked  int64  `json:"blocked"`
}

// runtimeView is a device seen on the network
type runtimeView struct {
	stats.RuntimeClient
	LastSeen   int64  `json:"last_seen"`
	Hostname   string `json:"hostname,omitempty"`
	Host       string `json:"host,omitempty"` // name in the home network
	Own        bool   `json:"own,omitempty"`  // the computer this program runs on
	MAC        string `json:"mac,omitempty"`
	Configured string `json:"configured,omitempty"` // ID of the matching client
	Router     bool   `json:"router,omitempty"`     // forwards the queries of other devices
}

func (s *Server) clientsGet(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	configured := make([]clientView, len(snap.Clients))
	index := make(map[string]*clientView, len(snap.Clients))
	for i, c := range snap.Clients {
		configured[i] = clientView{ClientConfig: c, Host: s.localHost(c.Name)}
		index[c.ID] = &configured[i]
	}

	router, _ := netip.AddrFromSlice(netutil.Router())
	runtime := []runtimeView{}
	for _, rc := range s.stats.RuntimeClients() {
		v := runtimeView{RuntimeClient: rc, LastSeen: unix(rc.LastSeen)}
		addr, err := parseAddr(rc.IP)
		if err == nil && s.names != nil {
			ip := addr.AsSlice()
			v.MAC = s.names.MACForIP(ip)
			v.Hostname = s.names.HostnameForIP(ip)
			v.Host = s.localHost(v.Hostname)
			v.Router = addr == router.Unmap()
			v.Own = netutil.IsOwn(ip)
		}
		if p := s.filter.Profile(addr, rc.ClientID); p != nil && p.ClientID != "" {
			v.Configured, v.Name = p.ClientID, p.ClientName
			if c := index[p.ClientID]; c != nil {
				v.Host = c.Host
				c.Queries += rc.Queries
				c.Blocked += rc.Blocked
				c.LastSeen = max(c.LastSeen, v.LastSeen)
			}
		}
		runtime = append(runtime, v)
	}
	ok(w, map[string]interface{}{"configured": configured, "runtime": runtime})
}

// localHost returns the name under which other devices can reach a device,
// "" when the name does not lead to an address
func (s *Server) localHost(device string) string {
	host := filtering.HostLabel(device)
	if host == "" || !s.dns.KnowsHost(host) {
		return ""
	}
	return host + ".lan"
}

// prepareClient validates a client and makes sure that its identifiers do
// not belong to another one
func prepareClient(c *config.Config, cl *config.ClientConfig) error {
	if err := cl.Validate(); err != nil {
		return err
	}
	seen := map[string]bool{}
	ids := cl.IDs[:0:0]
	for _, id := range cl.IDs {
		key := strings.ToLower(id)
		if !seen[key] {
			seen[key] = true
			ids = append(ids, id)
		}
	}
	cl.IDs = ids
	for _, other := range c.Clients {
		if other.ID == cl.ID {
			continue
		}
		if strings.EqualFold(other.Name, cl.Name) {
			return &config.ValidationError{Field: "name", Message: "a client with this name already exists"}
		}
		for _, id := range other.IDs {
			if seen[strings.ToLower(id)] {
				return &config.ValidationError{Field: "ids", Message: id + " already belongs to " + other.Name}
			}
		}
	}
	services, err := validServices(cl.BlockedServices)
	if err != nil {
		return err
	}
	cl.BlockedServices = services
	if cl.Upstreams == nil {
		cl.Upstreams = []string{}
	}
	return nil
}

func (s *Server) clientAdd(w http.ResponseWriter, r *http.Request) {
	cl := config.ClientConfig{UseGlobalConfig: true, FilteringEnabled: true, UseGlobalBlockedServices: true}
	if err := decode(r, &cl); err != nil {
		fail(w, err)
		return
	}
	cl.ID = config.NewID()
	err := s.update(func(c *config.Config) error {
		if err := prepareClient(c, &cl); err != nil {
			return err
		}
		c.Clients = append(c.Clients, cl)
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, cl)
}

func (s *Server) clientUpdate(w http.ResponseWriter, r *http.Request) {
	id := pathID(r, "/api/clients/")
	var cl config.ClientConfig
	if err := decode(r, &cl); err != nil {
		fail(w, err)
		return
	}
	cl.ID = id
	err := s.update(func(c *config.Config) error {
		for i := range c.Clients {
			if c.Clients[i].ID == id {
				if err := prepareClient(c, &cl); err != nil {
					return err
				}
				cl.BlockedUntil = c.Clients[i].BlockedUntil // see clientPause
				c.Clients[i] = cl
				return nil
			}
		}
		return notFound("client not found")
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, cl)
}

// clientPause turns off the internet for a device. A device from the network
// that has no entry yet gets one, preferably by its hardware address: its IP
// address may belong to another device tomorrow.
func (s *Server) clientPause(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID       string `json:"id"` // configured client, or a device seen in the network:
		IP       string `json:"ip"`
		ClientID string `json:"client_id"`
		Minutes  int    `json:"minutes"` // 0 = turn on again, -1 = no time limit
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	if req.Minutes < -1 || req.Minutes > 7*24*60 {
		fail(w, badRequest("pause must be between 0 minutes and 7 days"))
		return
	}
	until := int64(req.Minutes)
	if until > 0 {
		until = time.Now().Add(time.Duration(until) * time.Minute).Unix()
	}
	cl := config.ClientConfig{UseGlobalConfig: true, FilteringEnabled: true, SafeBrowsing: true, UseGlobalBlockedServices: true}
	if req.ID == "" {
		addr, err := parseAddr(req.IP)
		if err != nil {
			fail(w, badRequest("invalid client: "+req.IP))
			return
		}
		if req.ClientID == "" && s.cfg.Snapshot().QueryLog.AnonymizeClientIP {
			fail(w, conflict("devices cannot be recognised while addresses are anonymised"))
			return
		}
		if p := s.filter.Profile(addr, req.ClientID); p.ClientID != "" {
			req.ID = p.ClientID
		} else {
			cl.Name, cl.IDs = s.describe(addr, req.ClientID)
		}
	}
	err := s.update(func(c *config.Config) error {
		for i := range c.Clients {
			if c.Clients[i].ID == req.ID {
				c.Clients[i].BlockedUntil = until
				cl = c.Clients[i]
				return nil
			}
		}
		if req.ID != "" {
			return notFound("client not found")
		}
		cl.ID, cl.BlockedUntil = config.NewID(), until
		name := cl.Name
		for n := 2; nameTaken(c, cl.Name); n++ {
			cl.Name = fmt.Sprintf("%s (%d)", name, n)
		}
		if err := prepareClient(c, &cl); err != nil {
			return err
		}
		c.Clients = append(c.Clients, cl)
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, cl)
}

// describe returns the name and the best identifier of a device
func (s *Server) describe(addr netip.Addr, clientID string) (name string, ids []string) {
	id := addr.String()
	if clientID != "" {
		id = clientID
	} else if s.names != nil {
		if mac := s.names.MACForIP(addr.AsSlice()); mac != "" {
			id = mac
		}
	}
	if name = s.filter.ClientName(addr, clientID); name == "" {
		name = addr.String()
		if clientID != "" {
			name = clientID
		}
	}
	return name, []string{id}
}

func nameTaken(c *config.Config, name string) bool {
	for _, cl := range c.Clients {
		if strings.EqualFold(cl.Name, name) {
			return true
		}
	}
	return false
}

func (s *Server) clientDelete(w http.ResponseWriter, r *http.Request) {
	id := pathID(r, "/api/clients/")
	err := s.update(func(c *config.Config) error {
		for i := range c.Clients {
			if c.Clients[i].ID == id {
				c.Clients = append(c.Clients[:i], c.Clients[i+1:]...)
				return nil
			}
		}
		return notFound("client not found")
	})
	if err != nil {
		fail(w, err)
		return
	}
	ok(w, map[string]bool{"ok": true})
}
