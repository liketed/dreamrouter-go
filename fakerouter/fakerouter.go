// Package fakerouter is an in-memory stand-in for a Dream Router 7's UniFi OS
// login and Network application API, for tests. It mimics behaviour observed
// on a real router: cookie + CSRF sessions, the v2 static DNS API (no GET by
// ID, full records returned from POST/PUT), the classic client (DHCP
// reservation) and network API with its error codes, and the login limit.
//
// Tests can also change the router behind a client's back (as someone using
// the web UI would) with PutDNS, ModifyDNS, RemoveDNS, PutClient and
// ExpireSessions.
package fakerouter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Username  = "admin"
	Password  = "secret"
	NetworkID = "net-default"
)

type DNSRecord struct {
	ID         string `json:"_id"`
	RecordType string `json:"record_type"`
	Key        string `json:"key"`
	Value      string `json:"value"`
	Enabled    bool   `json:"enabled"`
	TTL        int64  `json:"ttl"`
	Priority   int64  `json:"priority"`
	Weight     int64  `json:"weight"`
	Port       int64  `json:"port"`
}

type Client struct {
	ID                    string `json:"_id"`
	MAC                   string `json:"mac"`
	Name                  string `json:"name,omitempty"`
	Hostname              string `json:"hostname,omitempty"`
	UseFixedIP            bool   `json:"use_fixedip"`
	FixedIP               string `json:"fixed_ip,omitempty"`
	NetworkID             string `json:"network_id,omitempty"`
	LocalDNSRecord        string `json:"local_dns_record,omitempty"`
	LocalDNSRecordEnabled bool   `json:"local_dns_record_enabled"`
	LastIP                string `json:"last_ip,omitempty"`
	Note                  string `json:"note,omitempty"`
	Noted                 bool   `json:"noted,omitempty"`
	Blocked               bool   `json:"blocked,omitempty"`
}

// Status is a connected or recently seen device, as listed by clients/active
// and clients/history.
type Status struct {
	MAC           string  `json:"mac"`
	IP            string  `json:"ip,omitempty"`
	LastIP        string  `json:"last_ip,omitempty"`
	DisplayName   string  `json:"display_name,omitempty"`
	Hostname      string  `json:"hostname,omitempty"`
	OUI           string  `json:"oui,omitempty"`
	ModelName     string  `json:"model_name,omitempty"`
	Status        string  `json:"status"`
	Type          string  `json:"type"`
	IsWired       bool    `json:"is_wired"`
	Blocked       bool    `json:"blocked"`
	UseFixedIP    bool    `json:"use_fixedip"`
	NetworkID     string  `json:"network_id,omitempty"`
	NetworkName   string  `json:"network_name,omitempty"`
	UplinkName    string  `json:"last_uplink_name,omitempty"`
	SwitchPort    float64 `json:"sw_port,omitempty"`
	WiredRateMbps float64 `json:"wired_rate_mbps,omitempty"`
	ESSID         string  `json:"essid,omitempty"`
	Radio         string  `json:"radio,omitempty"`
	RadioProto    string  `json:"radio_proto,omitempty"`
	Channel       float64 `json:"channel,omitempty"`
	Signal        float64 `json:"signal,omitempty"`
	TxBytes       float64 `json:"tx_bytes,omitempty"`
	RxBytes       float64 `json:"rx_bytes,omitempty"`
	Uptime        float64 `json:"uptime,omitempty"`
	FirstSeen     float64 `json:"first_seen,omitempty"`
	LastSeen      float64 `json:"last_seen,omitempty"`
}

type Router struct {
	*httptest.Server

	mu        sync.Mutex
	dns       []DNSRecord
	clients   []Client
	nextID    int
	sessions  map[string]bool
	logins    int
	limit     int // successful logins allowed in total before 429; 0 = unlimited
	listCalls int
	networks  []map[string]any
	leases    []Lease
	active    []Status
	offline   []Status
	stat      Stat
	forwards  []map[string]any

	autoBackups []AutoBackup
	staged      map[string][]byte // uploaded backups by backup_id
	schedule    map[string]any    // the super_mgmt setting
	restores    int
	mgmt        map[string]any // the mgmt setting (device SSH)
	routerSSH   bool
	mgmtWrites  int
	wifis       []map[string]any
	wifiApplies int
	portRoles   map[string]string // interface -> "LAN", "WAN", "WAN2"
	portLinks   map[string]bool   // interface -> cable connected
	pppoeOK     map[string]bool   // PPPoE usernames the "provider" accepts
	portWrites  int
	noTraffic   map[string]bool // network groups that are up but carry no traffic
	routes      []map[string]any
	ddns        []map[string]any
	radiusUsers []map[string]any
	radius      map[string]any // the radius setting; nil until set
	wgUsers     []map[string]any
	ovpnFetches map[string]int
	certs       []fakeCert
	activeCert  string
	customRole  bool // the account's role may not manage certificates
}

// Routes returns the stored static routes.
func (r *Router) Routes() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, len(r.routes))
	for i, rt := range r.routes {
		c := map[string]any{}
		for k, v := range rt {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

// routeInvalid mirrors the router's checks on a static route. Like the
// router, it accepts next hops outside the LANs (or the router itself) and
// duplicate names.
func (r *Router) routeInvalidLocked(rt map[string]any, id string) string {
	name, _ := rt["name"].(string)
	d, _ := rt["static-route_distance"].(float64)
	hop, _ := rt["static-route_nexthop"].(string)
	if name == "" || d < 1 || d > 255 || net.ParseIP(hop) == nil {
		return "api.err.InvalidPayload"
	}
	p, err := netip.ParsePrefix(fmt.Sprint(rt["static-route_network"]))
	if err != nil {
		return "api.err.InvalidPayload"
	}
	if p.Bits() == 0 {
		return "api.err.InvalidPayload"
	}
	if p != p.Masked() {
		return "api.err.InvalidDestinationNetwork"
	}
	for _, n := range r.networks {
		if np, err := netip.ParsePrefix(fmt.Sprint(n["ip_subnet"])); err == nil && np.Masked().Overlaps(p) {
			return "api.err.NoRoutesToDirectlyConnectedNetworks"
		}
	}
	for _, o := range r.routes {
		if o["_id"] != id && o["static-route_network"] == p.String() {
			return "api.err.DestinationNetworkExisted"
		}
	}
	return ""
}

func (r *Router) routing(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	id := strings.TrimPrefix(strings.TrimPrefix(req.URL.Path, "/proxy/network/api/s/default/rest/routing"), "/")
	var body map[string]any
	if req.Method == http.MethodPost || req.Method == http.MethodPut {
		_ = json.NewDecoder(req.Body).Decode(&body)
	}
	find := func() int {
		for i, rt := range r.routes {
			if rt["_id"] == id {
				return i
			}
		}
		return -1
	}
	switch {
	case req.Method == http.MethodGet:
		classicOK(w, r.routes)
	case req.Method == http.MethodPost && id == "":
		if code := r.routeInvalidLocked(body, ""); code != "" {
			classicErr(w, http.StatusBadRequest, code)
			return
		}
		body["_id"] = r.id()
		r.routes = append(r.routes, body)
		classicOK(w, []map[string]any{body})
	case req.Method == http.MethodPut:
		i := find()
		if i < 0 {
			classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
			return
		}
		merged := map[string]any{}
		for k, v := range r.routes[i] {
			merged[k] = v
		}
		for k, v := range body {
			merged[k] = v
		}
		if code := r.routeInvalidLocked(merged, id); code != "" {
			classicErr(w, http.StatusBadRequest, code)
			return
		}
		r.routes[i] = merged
		classicOK(w, []map[string]any{merged})
	case req.Method == http.MethodDelete:
		i := find()
		if i < 0 {
			classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
			return
		}
		r.routes = append(r.routes[:i], r.routes[i+1:]...)
		classicOK(w, []any{})
	default:
		classicErr(w, http.StatusBadRequest, "api.err.InvalidRequest")
	}
}

// Networks returns the stored networks (rest/networkconf), including
// internet connections and VPN servers, as raw JSON objects.
func (r *Router) Networks() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, len(r.networks))
	for i, n := range r.networks {
		c := map[string]any{}
		for k, v := range n {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

// RADIUSProfileID is the ID of the fake's built-in RADIUS profile.
const RADIUSProfileID = "radius-default"

// RADIUSUsers returns the stored RADIUS users.
func (r *Router) RADIUSUsers() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, len(r.radiusUsers))
	for i, u := range r.radiusUsers {
		c := map[string]any{}
		for k, v := range u {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

// radiusUsersHandler serves the v2 radius/users API: GET lists (a bare
// array), POST batch_add, batch_update and batch_delete (a list of IDs).
// The real router's own checks aren't known beyond needing a name; the fake
// also refuses duplicate names.
func (r *Router) radiusUsersHandler(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	action := strings.TrimPrefix(strings.TrimPrefix(req.URL.Path, "/proxy/network/v2/api/site/default/radius/users"), "/")
	reply := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"errorCode": 400, "message": code})
	}
	if req.Method == http.MethodGet && action == "" {
		reply(append([]map[string]any{}, r.radiusUsers...))
		return
	}
	if req.Method != http.MethodPost {
		fail("api.err.InvalidRequest")
		return
	}
	nameTaken := func(name, except string) bool {
		for _, u := range r.radiusUsers {
			if u["_id"] != except && strings.EqualFold(fmt.Sprint(u["name"]), name) {
				return true
			}
		}
		return false
	}
	switch action {
	case "batch_add", "batch_update":
		var users []map[string]any
		if json.NewDecoder(req.Body).Decode(&users) != nil {
			fail("api.err.InvalidPayload")
			return
		}
		for _, u := range users {
			name, _ := u["name"].(string)
			id, _ := u["_id"].(string)
			if name == "" || nameTaken(name, id) {
				fail("api.err.InvalidPayload")
				return
			}
		}
		for _, u := range users {
			if action == "batch_add" {
				u["_id"] = r.id()
				r.radiusUsers = append(r.radiusUsers, u)
				continue
			}
			found := false
			for i, o := range r.radiusUsers {
				if o["_id"] == u["_id"] {
					r.radiusUsers[i] = u
					found = true
				}
			}
			if !found {
				fail("api.err.IdInvalid")
				return
			}
		}
		reply(users)
	case "batch_delete":
		var ids []string
		if json.NewDecoder(req.Body).Decode(&ids) != nil {
			fail("api.err.InvalidPayload")
			return
		}
		kept := r.radiusUsers[:0]
		for _, u := range r.radiusUsers {
			drop := false
			for _, id := range ids {
				if u["_id"] == id {
					drop = true
				}
			}
			if !drop {
				kept = append(kept, u)
			}
		}
		r.radiusUsers = kept
		reply([]any{})
	default:
		fail("api.err.InvalidRequest")
	}
}

// WireGuardUsers returns the stored WireGuard users of every server.
func (r *Router) WireGuardUsers() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, len(r.wgUsers))
	for i, u := range r.wgUsers {
		c := map[string]any{}
		for k, v := range u {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

func (r *Router) staticObject(v map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !r.authorised(w, req) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (r *Router) portSuggest(w http.ResponseWriter, req *http.Request) {
	ports := map[string][]int{"wireguard": {51820, 51821, 51822}, "openvpn": {1194, 1195}}[req.URL.Query().Get("service")]
	r.staticObject(map[string]any{"available_ports": ports})(w, req)
}

// openVPNConfig serves vpn/openvpn/{id}/configuration: a client
// configuration as plain text, as the router makes it.
func (r *Router) openVPNConfig(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/proxy/network/v2/api/site/default/vpn/openvpn/"), "/configuration")
	for _, n := range r.networks {
		if n["_id"] == id && n["vpn_type"] == "openvpn-server" {
			w.Header().Set("Content-Type", "application/x-openvpn-profile")
			// The first request gets the file without certificates, as the
			// router gives it before it has made them.
			r.ovpnFetches[id]++
			pem := ""
			if r.ovpnFetches[id] > 1 {
				pem = "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"
			}
			key := strings.ReplaceAll(pem, "CERTIFICATE", "PRIVATE KEY")
			fmt.Fprintf(w, "client\ndev tun\nproto %v\nremote 203.0.113.7 %v\nauth-user-pass\ncipher AES-256-CBC\n<ca>\n%s</ca>\n<cert>\n%s</cert>\n<key>\n%s</key>\n",
				strings.ToLower(fmt.Sprint(n["vpn_protocol"])), n["local_port"], pem, pem, key)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{"errorCode": 404, "message": "api.err.NotFound"})
}

// wireGuardUsers serves wireguard/{server}/users (GET), users/batch (POST
// adds, PUT replaces) and users/batch_delete (POST, a list of IDs). It
// refuses a server that isn't a WireGuard server, users without a name or
// public key, and a duplicate address or public key on the server.
func (r *Router) wireGuardUsers(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	parts := strings.Split(strings.TrimPrefix(req.URL.Path, "/proxy/network/v2/api/site/default/wireguard/"), "/")
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(code string) { reply(http.StatusBadRequest, map[string]any{"errorCode": 400, "message": code}) }
	if len(parts) < 2 || parts[1] != "users" {
		fail("api.err.InvalidRequest")
		return
	}
	server := parts[0]
	ok := false
	for _, n := range r.networks {
		if n["_id"] == server && n["vpn_type"] == "wireguard-server" {
			ok = true
		}
	}
	if !ok {
		reply(http.StatusNotFound, map[string]any{"errorCode": 404, "message": "api.err.NotFound"})
		return
	}
	action := ""
	if len(parts) > 2 {
		action = parts[2]
	}
	var mine []map[string]any
	for _, u := range r.wgUsers {
		if u["network_id"] == server {
			mine = append(mine, u)
		}
	}
	switch {
	case req.Method == http.MethodGet && action == "":
		if mine == nil {
			mine = []map[string]any{}
		}
		reply(http.StatusOK, mine)
	case action == "batch" && (req.Method == http.MethodPost || req.Method == http.MethodPut):
		var users []map[string]any
		if json.NewDecoder(req.Body).Decode(&users) != nil {
			fail("api.err.InvalidPayload")
			return
		}
		for _, u := range users {
			id, _ := u["_id"].(string)
			if u["name"] == "" || u["name"] == nil || u["public_key"] == "" || u["public_key"] == nil {
				fail("api.err.InvalidPayload")
				return
			}
			for _, o := range mine {
				if o["_id"] != id && (o["interface_ip"] == u["interface_ip"] || o["public_key"] == u["public_key"]) {
					fail("api.err.WireguardUserAlreadyExists")
					return
				}
			}
		}
		for _, u := range users {
			u["network_id"] = server
			if req.Method == http.MethodPost {
				u["_id"] = r.id()
				r.wgUsers = append(r.wgUsers, u)
				continue
			}
			found := false
			for i, o := range r.wgUsers {
				if o["_id"] == u["_id"] {
					r.wgUsers[i], found = u, true
				}
			}
			if !found {
				fail("api.err.IdInvalid")
				return
			}
		}
		reply(http.StatusOK, users)
	case action == "batch_delete" && req.Method == http.MethodPost:
		var ids []string
		if json.NewDecoder(req.Body).Decode(&ids) != nil {
			fail("api.err.InvalidPayload")
			return
		}
		kept := r.wgUsers[:0]
		for _, u := range r.wgUsers {
			drop := false
			for _, id := range ids {
				if u["_id"] == id {
					drop = true
				}
			}
			if !drop {
				kept = append(kept, u)
			}
		}
		r.wgUsers = kept
		reply(http.StatusOK, []any{})
	default:
		fail("api.err.InvalidRequest")
	}
}

// DynamicDNS returns the stored dynamic DNS entries.
func (r *Router) DynamicDNS() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, len(r.ddns))
	for i, d := range r.ddns {
		c := map[string]any{}
		for k, v := range d {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

// dynamicDNS serves rest/dynamicdns. The real router's own checks on these
// entries aren't known beyond needing a service and host name, so the fake
// only checks those; the settings page's rules are in check.DynamicDNS.
func (r *Router) dynamicDNS(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	id := strings.TrimPrefix(strings.TrimPrefix(req.URL.Path, "/proxy/network/api/s/default/rest/dynamicdns"), "/")
	var body map[string]any
	if req.Method == http.MethodPost || req.Method == http.MethodPut {
		_ = json.NewDecoder(req.Body).Decode(&body)
	}
	invalid := func(d map[string]any) bool {
		s, _ := d["service"].(string)
		h, _ := d["host_name"].(string)
		return s == "" || h == ""
	}
	find := func() int {
		for i, d := range r.ddns {
			if d["_id"] == id {
				return i
			}
		}
		return -1
	}
	switch {
	case req.Method == http.MethodGet:
		classicOK(w, r.ddns)
	case req.Method == http.MethodPost && id == "":
		if invalid(body) {
			classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
			return
		}
		body["_id"] = r.id()
		body["site_id"] = "default"
		r.ddns = append(r.ddns, body)
		classicOK(w, []map[string]any{body})
	case req.Method == http.MethodPut:
		i := find()
		if i < 0 {
			classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
			return
		}
		merged := map[string]any{}
		for k, v := range r.ddns[i] {
			merged[k] = v
		}
		for k, v := range body {
			merged[k] = v
		}
		if invalid(merged) {
			classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
			return
		}
		r.ddns[i] = merged
		classicOK(w, []map[string]any{merged})
	case req.Method == http.MethodDelete:
		i := find()
		if i < 0 {
			classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
			return
		}
		r.ddns = append(r.ddns[:i], r.ddns[i+1:]...)
		classicOK(w, []any{})
	default:
		classicErr(w, http.StatusBadRequest, "api.err.InvalidRequest")
	}
}

// BlockTraffic makes a connection that is up carry no traffic (as a line
// whose provider routes nothing), so it never becomes the active uplink.
func (r *Router) BlockTraffic(group string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.noTraffic == nil {
		r.noTraffic = map[string]bool{}
	}
	r.noTraffic[group] = true
}

var fakePorts = []struct {
	idx         int
	name, iface string
	media       string
}{{1, "Port 1", "eth0", "2.5GE"}, {2, "Port 2", "eth1", "2.5GE"}, {3, "Port 3", "eth2", "2.5GE"}, {4, "Port 4", "eth3", "2.5GE"}, {5, "SFP+ 1", "eth4", "SFP+"}}

// AddWAN2 adds a second internet connection ("Internet 2", DHCP), as the
// router has even when it isn't used.
func (r *Router) AddWAN2() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.networks = append(r.networks, map[string]any{"_id": "net-wan2", "name": "Internet 2", "purpose": "wan", "attr_no_delete": true,
		"wan_networkgroup": "WAN2", "wan_type": "dhcp", "wan_vlan_enabled": false, "wan_dns_preference": "auto",
		"wan_failover_priority": 2.0, "wan_load_balance_type": "failover-only"})
}

// SetPortLink plugs a cable into a port (or pulls it).
func (r *Router) SetPortLink(iface string, up bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.portLinks[iface] = up
}

// AcceptPPPoE makes the "provider" accept a PPPoE username.
func (r *Router) AcceptPPPoE(username string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pppoeOK[username] = true
}

// PortRoles returns the port roles and how many times they were written.
func (r *Router) PortRoles() (map[string]string, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := map[string]string{}
	for k, v := range r.portRoles {
		c[k] = v
	}
	return c, r.portWrites
}

// wanUp reports whether the connection for a network group is up: its port
// has a link and, for PPPoE, the provider accepts the username.
func (r *Router) wanUpLocked(group string) (iface string, up bool) {
	for i, g := range r.portRoles {
		if g == group {
			iface = i
		}
	}
	if iface == "" || !r.portLinks[iface] {
		return iface, false
	}
	for _, n := range r.networks {
		if n["purpose"] == "wan" && n["wan_networkgroup"] == group {
			if n["wan_type"] == "pppoe" {
				u, _ := n["wan_username"].(string)
				return iface, r.pppoeOK[u]
			}
			return iface, true
		}
	}
	return iface, false
}

// devicesLocked returns stat/device with the router's ports and internet
// connections computed from the current state.
func (r *Router) devicesLocked() []map[string]any {
	out := make([]map[string]any, 0, len(r.stat.Devices))
	for _, d := range r.stat.Devices {
		c := map[string]any{}
		for k, v := range d {
			c[k] = v
		}
		if c["type"] == "udm" {
			var overrides, ports []map[string]any
			for _, p := range fakePorts {
				overrides = append(overrides, map[string]any{"ifname": p.iface, "networkgroup": r.portRoles[p.iface]})
				speed := 10
				if r.portLinks[p.iface] {
					speed = 1000
				}
				ports = append(ports, map[string]any{"port_idx": p.idx, "name": p.name, "ifname": p.iface, "media": p.media, "up": r.portLinks[p.iface], "speed": speed})
			}
			c["ethernet_overrides"], c["port_table"] = overrides, ports
			c["network_table"] = r.networkTableLocked()
			for group, key := range map[string]string{"WAN": "wan1", "WAN2": "wan2"} {
				iface, up := r.wanUpLocked(group)
				link := map[string]any{"name": iface, "ifname": iface, "up": up, "speed": 2500}
				for _, p := range fakePorts {
					if p.iface == iface {
						link["port_idx"] = p.idx
					}
				}
				if up {
					link["ip"] = map[string]string{"WAN": "203.0.113.7", "WAN2": "198.51.100.9"}[group]
				}
				if group == "WAN" {
					if old, ok := d["wan1"].(map[string]any); ok {
						for k, v := range old {
							if _, set := link[k]; !set {
								link[k] = v
							}
						}
					}
				}
				if addrs := r.wanIPv6Locked(group, up); addrs != nil {
					link["ipv6"] = addrs
				} else {
					link["ipv6"] = nil
				}
				c[key] = link
			}
			// Traffic goes out through the up connection with the best
			// priority, preferring ones that aren't failover-only.
			best, bestRank := "", 1e9
			for _, n := range r.networks {
				if n["purpose"] != "wan" {
					continue
				}
				group, _ := n["wan_networkgroup"].(string)
				if _, up := r.wanUpLocked(group); !up || r.noTraffic[group] {
					continue
				}
				rank, _ := n["wan_failover_priority"].(float64)
				if n["wan_load_balance_type"] == "failover-only" {
					rank += 1000
				}
				if rank < bestRank {
					best, bestRank = group, rank
				}
			}
			if best != "" {
				src := c[map[string]string{"WAN": "wan1", "WAN2": "wan2"}[best]].(map[string]any)
				// As the router: the uplink names its group and port.
				c["uplink"] = map[string]any{"name": map[string]string{"WAN": "ppp0", "WAN2": "ppp1"}[best], "ip": src["ip"], "up": true,
					"speed": 10000, "latency": 15, "comment": best, "physical_ports": []any{src["port_idx"]}}
			} else {
				c["uplink"] = map[string]any{"name": "", "up": false}
			}
		}
		out = append(out, c)
	}
	return out
}

// deviceItem serves PUT rest/device/{id}: the router's port roles.
func (r *Router) deviceItem(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	var body struct {
		Overrides []struct {
			Iface string `json:"ifname"`
			Group string `json:"networkgroup"`
		} `json:"ethernet_overrides"`
	}
	if req.Method != http.MethodPut || json.NewDecoder(req.Body).Decode(&body) != nil {
		classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
		return
	}
	roles, groups := map[string]string{}, map[string]int{}
	for _, o := range body.Overrides {
		if _, dup := roles[o.Iface]; dup || (o.Group != "LAN" && o.Group != "WAN" && o.Group != "WAN2") {
			classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
			return
		}
		roles[o.Iface] = o.Group
		groups[o.Group]++
	}
	if groups["WAN"] != 1 || groups["WAN2"] > 1 {
		classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
		return
	}
	r.portRoles = roles
	r.portWrites++
	classicOK(w, []any{})
}

// RouterSSH reports whether SSH to the router is on.
func (r *Router) RouterSSH() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.routerSSH
}

// Mgmt returns the stored mgmt setting (device SSH), and how many times it
// has been written. Each write gives it a new x_api_token, as on the router.
func (r *Router) Mgmt() (map[string]any, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := map[string]any{}
	for k, v := range r.mgmt {
		c[k] = v
	}
	return c, r.mgmtWrites
}

// system serves UniFi OS's /api/system: GET, and PATCH of ssh.enabled.
func (r *Router) system(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	if req.Method == http.MethodPatch {
		var body struct {
			SSH *struct {
				Enabled *bool `json:"enabled"`
			} `json:"ssh"`
		}
		_ = json.NewDecoder(req.Body).Decode(&body)
		if body.SSH != nil && body.SSH.Enabled != nil {
			r.routerSSH = *body.SSH.Enabled
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": "Dream Router 7", "ssh": r.routerSSH, "isSetup": true})
}

// AutoBackup is one of the router's automatic backups.
type AutoBackup struct {
	Filename string
	Version  string
	Time     time.Time
	Data     []byte
}

// fakeBackupMagic starts the fake router's backups: a JSON snapshot of its
// DNS records, clients, networks and port forwards. Real backups are
// encrypted .unf files the fake doesn't read.
const fakeBackupMagic = "FAKEUNF\n"

// FakeVersion is the Network application version the fake reports in backups.
const FakeVersion = "10.6.106"

type backupState struct {
	DNS      []DNSRecord      `json:"dns"`
	Clients  []Client         `json:"clients"`
	Networks []map[string]any `json:"networks"`
	Forwards []map[string]any `json:"forwards"`
}

// Backup returns a backup of the current state, as DownloadBackup would.
func (r *Router) Backup() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.backupLocked()
}

func (r *Router) backupLocked() []byte {
	b, _ := json.Marshal(backupState{DNS: r.dns, Clients: r.clients, Networks: r.networks, Forwards: r.forwards})
	return append([]byte(fakeBackupMagic), b...)
}

// PutAutoBackup adds an automatic backup.
func (r *Router) PutAutoBackup(b AutoBackup) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.autoBackups = append(r.autoBackups, b)
}

// AutoBackups returns the automatic backups.
func (r *Router) AutoBackups() []AutoBackup {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]AutoBackup(nil), r.autoBackups...)
}

// Restores counts completed restores.
func (r *Router) Restores() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.restores
}

// BackupSchedule returns the stored super_mgmt setting.
func (r *Router) BackupSchedule() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := map[string]any{}
	for k, v := range r.schedule {
		c[k] = v
	}
	return c
}

func (r *Router) cmdBackup(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	var body struct {
		Cmd      string `json:"cmd"`
		Days     int    `json:"days"`
		Filename string `json:"filename"`
		BackupID string `json:"backup_id"`
	}
	_ = json.NewDecoder(req.Body).Decode(&body)
	switch body.Cmd {
	case "list-backups":
		out := []map[string]any{}
		for _, b := range r.autoBackups {
			out = append(out, map[string]any{"filename": b.Filename, "version": b.Version, "time": b.Time.UnixMilli(),
				"size": len(b.Data), "type": "primary", "keep_forever": false})
		}
		classicOK(w, out)
	case "backup":
		classicOK(w, []map[string]any{{"url": "/dl/backup/" + FakeVersion + ".unf"}})
	case "delete-backup":
		for i, b := range r.autoBackups {
			if b.Filename == body.Filename {
				r.autoBackups = append(r.autoBackups[:i], r.autoBackups[i+1:]...)
				classicOK(w, []any{})
				return
			}
		}
		classicErr(w, http.StatusBadRequest, "api.err.InvalidBackup")
	case "restore":
		data, ok := r.staged[body.BackupID]
		if !ok {
			// The real router fails with an internal error for an unknown ID.
			http.Error(w, "HTTP Status 500 – Internal Server Error", http.StatusInternalServerError)
			return
		}
		var st backupState
		_ = json.Unmarshal(data[len(fakeBackupMagic):], &st)
		r.dns, r.clients, r.networks, r.forwards = st.DNS, st.Clients, st.Networks, st.Forwards
		delete(r.staged, body.BackupID)
		r.restores++
		// The restart ends every session.
		r.sessions = map[string]bool{}
		classicOK(w, []any{})
	default:
		classicErr(w, http.StatusNotFound, "api.err.NotFound")
	}
}

func (r *Router) downloadBackup(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	var data []byte
	switch {
	case strings.HasPrefix(req.URL.Path, "/proxy/network/dl/backup/"):
		data = r.backupLocked()
	case strings.HasPrefix(req.URL.Path, "/proxy/network/dl/autobackup/"):
		name := strings.TrimPrefix(req.URL.Path, "/proxy/network/dl/autobackup/")
		for _, b := range r.autoBackups {
			if b.Filename == name {
				data = b.Data
			}
		}
	}
	if data == nil {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
}

func (r *Router) uploadBackup(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	if err := req.ParseMultipartForm(32 << 20); err != nil {
		classicErr(w, http.StatusBadRequest, "the request doesn't contain a multipart/form-data or multipart/mixed stream")
		return
	}
	var data []byte
	var name string
	for _, files := range req.MultipartForm.File {
		for _, fh := range files {
			f, err := fh.Open()
			if err == nil {
				data, _ = io.ReadAll(f)
				f.Close()
				name = fh.Filename
			}
		}
	}
	if !bytes.HasPrefix(data, []byte(fakeBackupMagic)) || !json.Valid(data[len(fakeBackupMagic):]) {
		classicErr(w, http.StatusBadRequest, "api.err.InvalidBackup")
		return
	}
	if r.staged == nil {
		r.staged = map[string][]byte{}
	}
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", r.nextID+1)
	r.nextID++
	r.staged[id] = data
	classicOK(w, []map[string]any{{"backup_id": id, "version": FakeVersion, "filename": name, "filesize": len(data),
		"timestamp": "1791055953534", "sites": []map[string]any{{"name": "default", "desc": "Default"}}, "purpose": "application_backup"}})
}

func (r *Router) settings(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	if req.Method == http.MethodPut {
		var target map[string]any
		for _, set := range []map[string]any{r.schedule, r.mgmt} {
			if req.URL.Path == "/proxy/network/api/s/default/rest/setting/"+set["key"].(string)+"/"+set["_id"].(string) {
				target = set
			}
		}
		if target == nil {
			classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
			return
		}
		var body map[string]any
		_ = json.NewDecoder(req.Body).Decode(&body)
		for k, v := range body {
			target[k] = v
		}
		if target["key"] == "mgmt" {
			r.mgmtWrites++
			target["x_api_token"] = fmt.Sprintf("token-%d", r.mgmtWrites)
		}
		classicOK(w, []map[string]any{target})
		return
	}
	list := []map[string]any{r.schedule, r.mgmt, {"_id": "set-ntp", "key": "ntp", "setting_preference": "auto"}}
	if r.radius != nil {
		list = append(list, r.radius)
	}
	classicOK(w, list)
}

// RADIUSSetting returns the radius setting, or nil if it was never set.
func (r *Router) RADIUSSetting() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.radius == nil {
		return nil
	}
	c := map[string]any{}
	for k, v := range r.radius {
		c[k] = v
	}
	return c
}

// setRADIUS serves POST set/setting/radius, which creates the setting if
// the router has none.
func (r *Router) setRADIUS(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	var body map[string]any
	if req.Method != http.MethodPost || json.NewDecoder(req.Body).Decode(&body) != nil {
		classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
		return
	}
	if secret, _ := body["x_secret"].(string); body["enabled"] == true && (secret == "" || len(secret) > 48) {
		classicErr(w, http.StatusBadRequest, "api.err.RadiusSecretTooLong")
		return
	}
	if r.radius == nil {
		r.radius = map[string]any{"_id": "set-radius", "key": "radius"}
	}
	for k, v := range body {
		r.radius[k] = v
	}
	classicOK(w, []map[string]any{r.radius})
}

// PortForwards returns the stored port forwarding rules, as raw JSON objects.
func (r *Router) PortForwards() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, len(r.forwards))
	for i, f := range r.forwards {
		c := map[string]any{}
		for k, v := range f {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

// PutPortForward stores a rule as given (no validation) and returns its ID.
func (r *Router) PutPortForward(f map[string]any) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.id()
	c := map[string]any{"_id": id}
	for k, v := range f {
		c[k] = v
	}
	r.forwards = append(r.forwards, c)
	return id
}

// ModifyPortForward changes a stored rule, as an edit in the web UI would.
func (r *Router) ModifyPortForward(id string, fn func(map[string]any)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.forwards {
		if f["_id"] == id {
			fn(f)
		}
	}
}

// RemovePortForward deletes a stored rule, as the web UI would.
func (r *Router) RemovePortForward(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, f := range r.forwards {
		if f["_id"] == id {
			r.forwards = append(r.forwards[:i], r.forwards[i+1:]...)
			return
		}
	}
}

// pfPortCount checks a port field as the router does (numbers 1–65535,
// ranges in either order, lists) and returns how many ports it covers.
func pfPortCount(v any) (int, bool) {
	s, ok := v.(string)
	if !ok || s == "" {
		return 0, false
	}
	n := 0
	for _, item := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(item, "-")
		a, errA := strconv.Atoi(lo)
		b := a
		var errB error
		if isRange {
			b, errB = strconv.Atoi(hi)
		}
		if errA != nil || errB != nil || a < 1 || a > 65535 || b < 1 || b > 65535 {
			return 0, false
		}
		if b < a {
			a, b = b, a
		}
		n += b - a + 1
	}
	return n, true
}

// pfInvalid mirrors the router's own checks on a port forwarding rule,
// including that only a single port can be forwarded to a different one. Like
// the router, it accepts duplicates, reversed ranges, addresses outside the
// LANs or of the router, unknown WAN interfaces and a missing enabled field.
func pfInvalid(f map[string]any) string {
	name, _ := f["name"].(string)
	if name == "" {
		return "api.err.InvalidPayload"
	}
	n, ok := pfPortCount(f["dst_port"])
	if !ok {
		return "api.err.InvalidPayload"
	}
	if fp, present := f["fwd_port"]; present && fp != "" {
		m, ok := pfPortCount(fp)
		if !ok {
			return "api.err.InvalidPayload"
		}
		// Only a single port can be translated; ranges and lists must be
		// forwarded to the same ports.
		if m != n || (n > 1 && fp != f["dst_port"]) {
			return "api.err.IncorrectMultiportFwdPort"
		}
	}
	if ip, _ := f["fwd"].(string); net.ParseIP(ip) == nil || net.ParseIP(ip).To4() == nil {
		return "api.err.InvalidPayload"
	}
	switch f["proto"] {
	case "tcp", "udp", "tcp_udp":
	default:
		return "api.err.InvalidPayload"
	}
	if src, ok := f["src"].(string); ok && src != "any" {
		if net.ParseIP(src) == nil {
			if _, _, err := net.ParseCIDR(src); err != nil {
				return "api.err.InvalidPayload"
			}
		}
	}
	return ""
}

func (r *Router) portForwards(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	id := strings.TrimPrefix(strings.TrimPrefix(req.URL.Path, "/proxy/network/api/s/default/rest/portforward"), "/")
	find := func() int {
		for i, f := range r.forwards {
			if f["_id"] == id {
				return i
			}
		}
		return -1
	}
	var body map[string]any
	if req.Method == http.MethodPost || req.Method == http.MethodPut {
		_ = json.NewDecoder(req.Body).Decode(&body)
	}
	switch {
	case req.Method == http.MethodGet && id == "":
		classicOK(w, r.forwards)
	case req.Method == http.MethodPost && id == "":
		if code := pfInvalid(body); code != "" {
			classicErr(w, http.StatusBadRequest, code)
			return
		}
		body["_id"] = r.id()
		delete(body, "site_id")
		r.forwards = append(r.forwards, body)
		classicOK(w, []map[string]any{body})
	case req.Method == http.MethodPut && id != "":
		i := find()
		if i < 0 {
			classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
			return
		}
		merged := map[string]any{}
		for k, v := range r.forwards[i] {
			merged[k] = v
		}
		for k, v := range body {
			merged[k] = v
		}
		merged["_id"] = id
		if code := pfInvalid(merged); code != "" {
			classicErr(w, http.StatusBadRequest, code)
			return
		}
		r.forwards[i] = merged
		classicOK(w, []map[string]any{merged})
	case req.Method == http.MethodDelete && id != "":
		i := find()
		if i < 0 {
			classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
			return
		}
		r.forwards = append(r.forwards[:i], r.forwards[i+1:]...)
		classicOK(w, []any{})
	default:
		classicErr(w, http.StatusBadRequest, "api.err.InvalidRequest")
	}
}

// Stat is what the router reports for stat/health, stat/sysinfo and
// stat/device, as raw JSON objects. Defaults resemble a Dream Router 7 with
// one access point; change them with ModifyStat.
type Stat struct {
	Health  []map[string]any
	Sysinfo map[string]any
	Devices []map[string]any
}

func defaultStat() Stat {
	return Stat{
		Health: []map[string]any{
			{"subsystem": "wlan", "status": "ok", "num_user": 21, "num_guest": 1, "num_ap": 1},
			{"subsystem": "wan", "status": "ok", "wan_ip": "203.0.113.7", "num_sta": 42, "isp_name": "Example ISP", "asn": 64500,
				"gw_system-stats": map[string]any{"cpu": "13.9", "mem": "58.2", "uptime": "581852"},
				"uptime_stats":    map[string]any{"WAN": map[string]any{"availability": 99.5, "latency_average": 6}}},
			{"subsystem": "www", "status": "ok", "latency": 15, "uptime": 196631, "drops": 2},
			{"subsystem": "lan", "status": "ok", "num_user": 20, "num_guest": 0, "num_sw": 1},
			{"subsystem": "vpn", "status": "unknown"},
		},
		Sysinfo: map[string]any{"name": "Dream Router 7", "version": "10.6.106", "console_display_version": "5.1.33",
			"timezone": "Europe/Dublin", "uptime": 581855, "update_available": false},
		Devices: []map[string]any{
			{"type": "udm", "model": "UDMA67A", "name": "Dream Router 7", "mac": "94:2a:6f:00:00:01", "ip": "203.0.113.7",
				"version": "5.1.33.34087", "upgradable": false, "state": 1, "uptime": 581852, "num_sta": 42,
				"system-stats": map[string]any{"cpu": "13.9", "mem": "58.2", "uptime": "581852"},
				"sys_stats":    map[string]any{"loadavg_1": "2.75", "mem_total": 3009642496, "mem_used": 1752711168},
				"temperatures": []any{map[string]any{"name": "CPU", "type": "cpu", "value": 60.5}},
				"uplink":       map[string]any{"name": "ppp0", "ip": "203.0.113.7", "up": true, "speed": 10000, "latency": 15},
				"wan1":         map[string]any{"name": "eth3", "ip": "203.0.113.7", "up": true, "speed": 2500, "latency": 5},
				"speedtest-status": map[string]any{"rundate": 0, "xput_download": 0.0, "xput_upload": 0.0, "latency": 0,
					"server": map[string]any{"provider": "", "city": ""}}},
			{"type": "uap", "model": "U7PRO", "name": "U7 Pro", "mac": "94:2a:6f:00:00:02", "ip": "192.168.1.3",
				"version": "8.7.11.19419", "upgradable": false, "state": 1, "uptime": 990000, "num_sta": 18},
		},
	}
}

// ModifyStat changes what the status endpoints report.
func (r *Router) ModifyStat(fn func(*Stat)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fn(&r.stat)
}

func (r *Router) statHandler(data func() any) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !r.authorised(w, req) {
			return
		}
		classicOK(w, data())
	}
}

// PutActive adds a connected device to clients/active.
func (r *Router) PutActive(s Status) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s.Status = "online"
	r.active = append(r.active, s)
}

// PutOffline adds a recently seen, now offline device to clients/history.
func (r *Router) PutOffline(s Status) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s.Status = "offline"
	r.offline = append(r.offline, s)
}

// statusList returns the list with each device's blocked and reservation
// state from its client record, as the real router reports them.
func (r *Router) statusList(list []Status) []Status {
	out := make([]Status, 0, len(list))
	for _, s := range list {
		for _, c := range r.clients {
			if c.MAC == s.MAC {
				s.Blocked, s.UseFixedIP = c.Blocked, c.UseFixedIP
			}
		}
		out = append(out, s)
	}
	return out
}

func (r *Router) clientsActive(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	writeJSON(w, http.StatusOK, r.statusList(r.active))
}

func (r *Router) clientsHistory(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	writeJSON(w, http.StatusOK, r.statusList(r.offline))
}

// Lease is a DHCP lease, as listed by active-leases.
type Lease struct {
	IP             string  `json:"ip"`
	MAC            string  `json:"mac"`
	Hostname       string  `json:"hostname,omitempty"`
	Name           string  `json:"name,omitempty"`
	DisplayName    string  `json:"display_name,omitempty"`
	OUI            string  `json:"oui,omitempty"`
	NetworkID      string  `json:"network_id"`
	Status         string  `json:"status,omitempty"`
	ClientType     string  `json:"client_type,omitempty"`
	UseFixedIP     bool    `json:"use_fixedip"`
	FixedIP        string  `json:"fixed_ip,omitempty"`
	LocalDNSRecord string  `json:"local_dns_record,omitempty"`
	ExpiresUnix    float64 `json:"lease_expiration_time"`
}

// PutLease adds a DHCP lease, as if a device had been given an address.
func (r *Router) PutLease(l Lease) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if l.NetworkID == "" {
		l.NetworkID = NetworkID
	}
	r.leases = append(r.leases, l)
}

func (r *Router) activeLeases(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	// Reservations made since the lease was handed out show in the listing,
	// as on the real router.
	out := make([]Lease, 0, len(r.leases))
	for _, l := range r.leases {
		for _, c := range r.clients {
			if c.MAC == l.MAC {
				l.UseFixedIP, l.FixedIP = c.UseFixedIP, c.FixedIP
				if c.LocalDNSRecordEnabled {
					l.LocalDNSRecord = c.LocalDNSRecord
				}
			}
		}
		out = append(out, l)
	}
	writeJSON(w, http.StatusOK, map[string]any{"dhcp_lease_info": out})
}

// New starts a fake router with one network, "Default", 192.168.1.1/24.
func New() *Router {
	r := &Router{sessions: map[string]bool{}, ovpnFetches: map[string]int{}, networks: []map[string]any{
		{"_id": NetworkID, "name": "Default", "purpose": "corporate", "ip_subnet": "192.168.1.1/24", "attr_no_delete": true,
			"dhcpd_enabled": true, "dhcpd_start": "192.168.1.6", "dhcpd_stop": "192.168.1.254", "domain_name": "localdomain"},
		{"_id": "net-wan", "name": "Internet 1", "purpose": "wan", "attr_no_delete": true, "wan_networkgroup": "WAN",
			"wan_type": "pppoe", "wan_username": "user@isp.example", "x_wan_password": "isp-password", "wan_vlan_enabled": true,
			"wan_vlan": 10.0, "wan_dns_preference": "auto", "wan_failover_priority": 1.0, "wan_load_balance_type": "weighted"},
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", r.login)
	mux.HandleFunc("/api/auth/logout", r.logout)
	mux.HandleFunc("/api/userCertificates", r.userCertificates)
	mux.HandleFunc("/api/userCertificates/", r.userCertificates)
	mux.HandleFunc("/proxy/network/v2/api/site/default/static-dns", r.dnsCollection)
	mux.HandleFunc("/proxy/network/v2/api/site/default/static-dns/", r.dnsItem)
	mux.HandleFunc("/proxy/network/v2/api/site/default/active-leases", r.activeLeases)
	mux.HandleFunc("/proxy/network/v2/api/site/default/clients/active", r.clientsActive)
	mux.HandleFunc("/proxy/network/v2/api/site/default/clients/history", r.clientsHistory)
	mux.HandleFunc("/proxy/network/api/s/default/rest/networkconf", r.networkCollection)
	mux.HandleFunc("/proxy/network/api/s/default/rest/networkconf/", r.networkItem)
	mux.HandleFunc("/proxy/network/api/s/default/rest/user", r.userCollection)
	mux.HandleFunc("/proxy/network/api/s/default/rest/user/", r.userItem)
	mux.HandleFunc("/proxy/network/api/s/default/cmd/stamgr", r.stamgr)
	mux.HandleFunc("/proxy/network/api/s/default/cmd/backup", r.cmdBackup)
	mux.HandleFunc("/proxy/network/dl/backup/", r.downloadBackup)
	mux.HandleFunc("/proxy/network/dl/autobackup/", r.downloadBackup)
	mux.HandleFunc("/proxy/network/upload/backup", r.uploadBackup)
	mux.HandleFunc("/proxy/network/api/s/default/rest/setting", r.settings)
	mux.HandleFunc("/proxy/network/api/s/default/set/setting/radius", r.setRADIUS)
	mux.HandleFunc("/proxy/network/api/s/default/rest/setting/", r.settings)
	r.routerSSH = true
	r.mgmt = map[string]any{"_id": "set-mgmt", "key": "mgmt", "x_ssh_enabled": true, "x_ssh_username": "fakeadmin",
		"x_ssh_password": "fake-password", "x_ssh_auth_password_enabled": true, "x_ssh_bind_wildcard": false, "x_api_token": "token-0"}
	mux.HandleFunc("/api/system", r.system)
	mux.HandleFunc("/proxy/network/api/s/default/rest/wlanconf", r.wlanconf)
	mux.HandleFunc("/proxy/network/api/s/default/rest/wlanconf/", r.wlanconf)
	mux.HandleFunc("/proxy/network/v2/api/site/default/apgroups", r.staticJSON([]map[string]any{
		{"_id": "apgroup-default", "attr_hidden_id": "default", "name": "All APs", "for_wlanconf": false}}, false))
	mux.HandleFunc("/proxy/network/api/s/default/rest/usergroup", r.staticJSON([]map[string]any{
		{"_id": "usergroup-default", "attr_hidden_id": "Default", "name": "Default"}}, true))
	r.wifis = []map[string]any{{"_id": "wlan-home", "name": "home", "enabled": true, "hide_ssid": false, "security": "wpapsk",
		"x_passphrase": "home-password", "networkconf_id": NetworkID, "wlan_bands": []any{"2g", "5g", "6g"}}}
	r.schedule = map[string]any{"_id": "set-super-mgmt", "key": "super_mgmt", "autobackup_enabled": true,
		"autobackup_cron_expr": "30 0 1 * *", "autobackup_timezone": "Europe/Dublin", "autobackup_days": 0}
	mux.HandleFunc("/proxy/network/api/s/default/rest/dynamicdns", r.dynamicDNS)
	mux.HandleFunc("/proxy/network/api/s/default/rest/radiusprofile", r.staticJSON([]map[string]any{
		{"_id": RADIUSProfileID, "name": "Default", "attr_no_delete": true, "attr_hidden_id": "Default"},
		{"_id": "radius-uid", "name": "UID", "attr_no_delete": false},
	}, true))
	mux.HandleFunc("/proxy/network/v2/api/site/default/radius/users", r.radiusUsersHandler)
	mux.HandleFunc("/proxy/network/v2/api/site/default/network/port-suggest", r.portSuggest)
	mux.HandleFunc("/proxy/network/v2/api/site/default/vpn/openvpn/", r.openVPNConfig)
	mux.HandleFunc("/proxy/network/v2/api/site/default/wireguard/", r.wireGuardUsers)
	mux.HandleFunc("/proxy/network/v2/api/site/default/radius/users/", r.radiusUsersHandler)
	mux.HandleFunc("/proxy/network/api/s/default/rest/dynamicdns/", r.dynamicDNS)
	mux.HandleFunc("/proxy/network/api/s/default/rest/routing", r.routing)
	mux.HandleFunc("/proxy/network/api/s/default/rest/routing/", r.routing)
	mux.HandleFunc("/proxy/network/api/s/default/rest/portforward", r.portForwards)
	mux.HandleFunc("/proxy/network/api/s/default/rest/portforward/", r.portForwards)
	mux.HandleFunc("/proxy/network/api/s/default/stat/health", r.statHandler(func() any { return r.stat.Health }))
	mux.HandleFunc("/proxy/network/api/s/default/stat/sysinfo", r.statHandler(func() any { return []map[string]any{r.stat.Sysinfo} }))
	mux.HandleFunc("/proxy/network/api/s/default/stat/device", r.statHandler(func() any { return r.devicesLocked() }))
	mux.HandleFunc("/proxy/network/api/s/default/rest/device/", r.deviceItem)
	r.portRoles = map[string]string{"eth0": "LAN", "eth1": "LAN", "eth2": "LAN", "eth3": "WAN", "eth4": "WAN2"}
	r.portLinks = map[string]bool{"eth0": true, "eth2": true, "eth3": true}
	r.pppoeOK = map[string]bool{"user@isp.example": true}
	r.stat = defaultStat()
	r.Server = httptest.NewTLSServer(mux)
	return r
}

// Host returns host:port of the server.
func (r *Router) Host() string { return strings.TrimPrefix(r.URL, "https://") }

func (r *Router) id() string { r.nextID++; return fmt.Sprintf("%024x", r.nextID) }

// DNS returns a copy of the static DNS records.
func (r *Router) DNS() []DNSRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]DNSRecord(nil), r.dns...)
}

// Clients returns a copy of the clients.
func (r *Router) Clients() []Client {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Client(nil), r.clients...)
}

// PutDNS stores a record directly and returns its ID.
func (r *Router) PutDNS(rec DNSRecord) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec.ID = r.id()
	r.dns = append(r.dns, rec)
	return rec.ID
}

// PutClient stores a client directly (e.g. a device seen on the network).
func (r *Router) PutClient(c Client) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	c.ID = r.id()
	r.clients = append(r.clients, c)
	return c.ID
}

// Client returns the client with the given MAC.
func (r *Router) Client(mac string) (Client, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.clients {
		if c.MAC == mac {
			return c, true
		}
	}
	return Client{}, false
}

// ModifyDNS changes a stored record directly.
func (r *Router) ModifyDNS(id string, fn func(*DNSRecord)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.dns {
		if r.dns[i].ID == id {
			fn(&r.dns[i])
		}
	}
}

// RemoveDNS deletes a stored record directly.
func (r *Router) RemoveDNS(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, rec := range r.dns {
		if rec.ID == id {
			r.dns = append(r.dns[:i], r.dns[i+1:]...)
			return
		}
	}
}

// ModifyClient changes a stored client directly.
func (r *Router) ModifyClient(mac string, fn func(*Client)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.clients {
		if r.clients[i].MAC == mac {
			fn(&r.clients[i])
		}
	}
}

// ExpireSessions logs every client out, as if their sessions timed out.
func (r *Router) ExpireSessions() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions = map[string]bool{}
}

// SetLoginLimit sets how many successful logins are allowed in total before
// the router answers 429 (0 = unlimited), e.g. to simulate the limit resetting.
func (r *Router) SetLoginLimit(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.limit = n
}

// LoginCount returns the number of successful logins so far.
func (r *Router) LoginCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.logins
}

// ListCalls returns how many times static DNS records were listed.
func (r *Router) ListCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.listCalls
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// v2 and login error format.
func v2Err(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"code": code, "message": msg, "errorCode": status})
}

// Classic error format.
func classicErr(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"meta": map[string]any{"rc": "error", "msg": code}, "data": []any{}})
}

func classicOK(w http.ResponseWriter, data any) {
	writeJSON(w, http.StatusOK, map[string]any{"meta": map[string]any{"rc": "ok"}, "data": data})
}

func (r *Router) login(w http.ResponseWriter, req *http.Request) {
	var body struct{ Username, Password string }
	_ = json.NewDecoder(req.Body).Decode(&body)
	r.mu.Lock()
	defer r.mu.Unlock()
	if body.Username != Username || body.Password != Password {
		v2Err(w, http.StatusForbidden, "AUTHENTICATION_FAILED_INVALID_CREDENTIALS", "Invalid username or password")
		return
	}
	if r.limit > 0 && r.logins >= r.limit {
		v2Err(w, http.StatusTooManyRequests, "AUTHENTICATION_FAILED_LIMIT_REACHED", "You've reached the login attempt limit")
		return
	}
	r.logins++
	token := fmt.Sprintf("session-%d", r.logins)
	r.sessions[token] = true
	http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: token, Path: "/"})
	w.Header().Set("X-CSRF-Token", "csrf-1")
	writeJSON(w, http.StatusOK, map[string]any{"username": Username})
}

// Logins returns how many logins succeeded.
func (r *Router) Logins() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.logins
}

// EndSessions ends every session, as the router does when they expire.
func (r *Router) EndSessions() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions = map[string]bool{}
}

func (r *Router) logout(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, err := req.Cookie("TOKEN"); err == nil {
		delete(r.sessions, c.Value)
	}
	w.WriteHeader(http.StatusOK)
}

func (r *Router) authorised(w http.ResponseWriter, req *http.Request) bool {
	c, err := req.Cookie("TOKEN")
	if err != nil || !r.sessions[c.Value] {
		v2Err(w, http.StatusUnauthorized, "api.err.UserNotAuthenticated", "User not authenticated")
		return false
	}
	if req.Method != http.MethodGet && req.Header.Get("X-CSRF-Token") != "csrf-1" {
		v2Err(w, http.StatusForbidden, "api.err.InvalidCsrf", "Invalid CSRF token")
		return false
	}
	return true
}

// ---- static DNS (v2) ----

func (r *Router) dnsCollection(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	switch req.Method {
	case http.MethodGet:
		r.listCalls++
		if r.dns == nil {
			writeJSON(w, http.StatusOK, []DNSRecord{})
			return
		}
		writeJSON(w, http.StatusOK, r.dns)
	case http.MethodPost:
		var rec DNSRecord
		_ = json.NewDecoder(req.Body).Decode(&rec)
		if !r.validateDNS(w, rec, "") {
			return
		}
		rec.ID = r.id()
		r.dns = append(r.dns, rec)
		writeJSON(w, http.StatusOK, rec)
	default:
		v2Err(w, http.StatusMethodNotAllowed, "", "Method Not Allowed")
	}
}

func (r *Router) dnsItem(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	id := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
	idx := -1
	for i, rec := range r.dns {
		if rec.ID == id {
			idx = i
		}
	}
	if req.Method != http.MethodPut && req.Method != http.MethodDelete {
		v2Err(w, http.StatusMethodNotAllowed, "", "Method Not Allowed")
		return
	}
	if idx < 0 {
		v2Err(w, http.StatusNotFound, "api.err.StaticDnsRecordNotFound", "Static DNS Record not found")
		return
	}
	if req.Method == http.MethodDelete {
		r.dns = append(r.dns[:idx], r.dns[idx+1:]...)
		w.WriteHeader(http.StatusOK)
		return
	}
	var rec DNSRecord
	_ = json.NewDecoder(req.Body).Decode(&rec)
	if !r.validateDNS(w, rec, id) {
		return
	}
	rec.ID = id
	r.dns[idx] = rec
	writeJSON(w, http.StatusOK, rec)
}

// validateDNS applies the router's checks that matter for tests.
func (r *Router) validateDNS(w http.ResponseWriter, rec DNSRecord, selfID string) bool {
	invalid := func(msg string) bool {
		v2Err(w, http.StatusBadRequest, "api.err.StaticDnsRecordInvalidParameters", msg)
		return false
	}
	switch rec.RecordType {
	case "A":
		if ip := net.ParseIP(rec.Value); ip == nil || ip.To4() == nil {
			return invalid("Invalid IPv4 Address")
		}
	case "AAAA":
		if ip := net.ParseIP(rec.Value); ip == nil || ip.To4() != nil {
			return invalid("Invalid IPv6 Address")
		}
	case "NS":
		if net.ParseIP(rec.Value) == nil {
			return invalid("Target DNS server address must be a valid IPv4 or IPv6 Address")
		}
	case "CNAME":
		if rec.Key == rec.Value {
			return invalid("Invalid CNAME record! Domain name cannot be the same as alias name.")
		}
	case "MX", "SRV", "TXT":
	default:
		return invalid("Invalid record type")
	}
	for _, o := range r.dns {
		if o.ID == selfID || o.Key != rec.Key {
			continue
		}
		if o.RecordType == rec.RecordType && o.Value == rec.Value {
			v2Err(w, http.StatusBadRequest, "api.err.StaticDnsRecordAlreadyExists", "Static DNS Record Already Exists")
			return false
		}
		if o.RecordType == "CNAME" || rec.RecordType == "CNAME" {
			v2Err(w, http.StatusBadRequest, "api.err.StaticDnsCnameAliasOverlapsWithOtherRecords", "CNAME Alias Overlaps With Other Records")
			return false
		}
	}
	for _, c := range r.clients {
		if c.UseFixedIP && c.LocalDNSRecordEnabled && strings.EqualFold(c.LocalDNSRecord, rec.Key) {
			v2Err(w, http.StatusBadRequest, "api.err.StaticDnsOverlapsWithDeviceLocalDns", "Static DNS overlaps with device local DNS")
			return false
		}
	}
	return true
}

// ---- networks and clients (classic) ----

func (r *Router) networkCollection(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	if req.Method != http.MethodPost {
		classicOK(w, r.networks)
		return
	}
	var n map[string]any
	if json.NewDecoder(req.Body).Decode(&n) != nil {
		classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
		return
	}
	// The router's own checks on a new network. Like the router, it accepts
	// duplicate names and public subnets.
	vpn := n["purpose"] == "remote-user-vpn"
	if p, ok := n["vpn_protocol"]; ok && p != "TCP" && p != "UDP" {
		classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload") // the router's pattern: upper case only
		return
	}
	if vpn && (n["vpn_type"] == "l2tp-server" || n["vpn_type"] == "openvpn-server") && (r.radius == nil || r.radius["enabled"] != true) {
		classicErr(w, http.StatusBadRequest, "api.err.RadiusServerNotEnabled")
		return
	}
	vlan, _ := n["vlan"].(float64)
	if !vpn && (vlan < 2 || vlan > 4094) {
		classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
		return
	}
	p, err := netip.ParsePrefix(fmt.Sprint(n["ip_subnet"]))
	if err != nil || p.Addr() == p.Masked().Addr() {
		classicErr(w, http.StatusBadRequest, "api.err.IncorrectIPSubnetSpec")
		return
	}
	for _, o := range r.networks {
		if ov, _ := o["vlan"].(float64); !vpn && ov == vlan && o["vlan_enabled"] == true {
			classicErr(w, http.StatusBadRequest, "api.err.VlanUsed")
			return
		}
		if op, err := netip.ParsePrefix(fmt.Sprint(o["ip_subnet"])); err == nil && op.Masked().Overlaps(p.Masked()) {
			classicErr(w, http.StatusBadRequest, "api.err.SubnetOverlapped")
			return
		}
	}
	start, err1 := netip.ParseAddr(fmt.Sprint(n["dhcpd_start"]))
	stop, err2 := netip.ParseAddr(fmt.Sprint(n["dhcpd_stop"]))
	if err1 != nil || err2 != nil || !p.Masked().Contains(start) || !p.Masked().Contains(stop) || stop.Less(start) {
		classicErr(w, http.StatusBadRequest, "api.err.InvalidDHCPRange")
		return
	}
	n["_id"] = r.id()
	r.networks = append(r.networks, n)
	classicOK(w, []map[string]any{n})
}

// WiFis returns the stored Wi-Fi networks, as raw JSON objects.
func (r *Router) WiFis() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, len(r.wifis))
	for i, w := range r.wifis {
		c := map[string]any{}
		for k, v := range w {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

// ModifyWiFi changes a stored Wi-Fi network by name, as the web UI would.
func (r *Router) ModifyWiFi(name string, fn func(map[string]any)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, w := range r.wifis {
		if w["name"] == name {
			fn(w)
		}
	}
}

// WiFiApplies counts how many times the access points have had to re-apply
// their settings (each Wi-Fi network created, changed or deleted).
func (r *Router) WiFiApplies() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.wifiApplies
}

// wifis serves rest/wlanconf, with the router's own checks: a password of
// at least 8 characters, a name of at most 32 bytes and an existing
// network. Like the router, it accepts duplicate names and 64-character
// passwords that aren't hex.
func (r *Router) wlanconf(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	id := strings.TrimPrefix(strings.TrimPrefix(req.URL.Path, "/proxy/network/api/s/default/rest/wlanconf"), "/")
	var body map[string]any
	if req.Method == http.MethodPost || req.Method == http.MethodPut {
		_ = json.NewDecoder(req.Body).Decode(&body)
	}
	valid := func(wl map[string]any) string {
		name, _ := wl["name"].(string)
		pw, _ := wl["x_passphrase"].(string)
		if name == "" || len(name) > 32 || (wl["security"] == "wpapsk" && len(pw) < 8) {
			return "api.err.InvalidPayload"
		}
		for _, n := range r.networks {
			if n["_id"] == wl["networkconf_id"] {
				return ""
			}
		}
		return "api.err.InvalidNetworkConfId"
	}
	find := func() int {
		for i, wl := range r.wifis {
			if wl["_id"] == id {
				return i
			}
		}
		return -1
	}
	switch {
	case req.Method == http.MethodGet:
		classicOK(w, r.wifis)
	case req.Method == http.MethodPost && id == "":
		if code := valid(body); code != "" {
			classicErr(w, http.StatusBadRequest, code)
			return
		}
		body["_id"] = r.id()
		r.wifis = append(r.wifis, body)
		r.wifiApplies++
		classicOK(w, []map[string]any{body})
	case req.Method == http.MethodPut:
		i := find()
		if i < 0 {
			classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
			return
		}
		merged := map[string]any{}
		for k, v := range r.wifis[i] {
			merged[k] = v
		}
		for k, v := range body {
			merged[k] = v
		}
		if code := valid(merged); code != "" {
			classicErr(w, http.StatusBadRequest, code)
			return
		}
		r.wifis[i] = merged
		r.wifiApplies++
		classicOK(w, []map[string]any{merged})
	case req.Method == http.MethodDelete:
		i := find()
		if i < 0 {
			classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
			return
		}
		r.wifis = append(r.wifis[:i], r.wifis[i+1:]...)
		r.wifiApplies++
		classicOK(w, []any{})
	default:
		classicErr(w, http.StatusBadRequest, "api.err.InvalidRequest")
	}
}

// Network returns a copy of the stored network with the given name.
func (r *Router) Network(name string) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.networks {
		if n["name"] == name {
			c := map[string]any{}
			for k, v := range n {
				c[k] = v
			}
			return c
		}
	}
	return nil
}

// ModifyNetwork changes a stored network directly, as someone using the web
// UI would.
func (r *Router) ModifyNetwork(name string, fn func(map[string]any)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.networks {
		if n["name"] == name {
			fn(n)
		}
	}
}

var digitsAndDots = regexp.MustCompile(`^[0-9.]+$`)

// networkItem updates a network, with the real router's checks for network
// boot settings: an empty or null boot file is rejected (even with boot off),
// as is boot on without a file, and a server that looks like an IP but isn't
// one. Host names, spaces and commas are accepted, as on the real router.
func (r *Router) networkItem(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	id := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
	if req.Method == http.MethodDelete {
		for i, n := range r.networks {
			if n["_id"] == id {
				if n["attr_no_delete"] == true {
					classicErr(w, http.StatusBadRequest, "api.err.InvalidRequest")
					return
				}
				r.networks = append(r.networks[:i], r.networks[i+1:]...)
				classicOK(w, []any{})
				return
			}
		}
		classicErr(w, http.StatusBadRequest, "api.err.IdInvalid")
		return
	}
	if req.Method != http.MethodPut {
		classicErr(w, http.StatusMethodNotAllowed, "api.err.MethodNotAllowed")
		return
	}
	var fields map[string]any
	if json.NewDecoder(req.Body).Decode(&fields) != nil {
		classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
		return
	}
	for _, n := range r.networks {
		if n["_id"] != id {
			continue
		}
		updated := map[string]any{}
		for k, v := range n {
			updated[k] = v
		}
		for k, v := range fields {
			updated[k] = v
		}
		if v, ok := fields["dhcpd_boot_filename"]; ok {
			if s, _ := v.(string); s == "" {
				classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
				return
			}
		}
		if s, _ := updated["dhcpd_boot_server"].(string); s != "" && digitsAndDots.MatchString(s) && net.ParseIP(s) == nil {
			classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
			return
		}
		if on, _ := updated["dhcpd_boot_enabled"].(bool); on {
			if f, _ := updated["dhcpd_boot_filename"].(string); f == "" {
				classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
				return
			}
		}
		// The router's checks on DHCP options: lease time a whole number up to
		// a year (anything lower, even 0, is accepted), NTP servers IP
		// addresses, and a domain name without spaces or commas. DNS servers
		// are not checked at all.
		if v, ok := fields["dhcpd_leasetime"]; ok {
			f, isNum := v.(float64)
			if !isNum || f != float64(int64(f)) {
				classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
				return
			}
			if f > 31536000 {
				classicErr(w, http.StatusBadRequest, "api.err.IncorrectNumberRange")
				return
			}
		}
		for _, k := range []string{"dhcpd_ntp_1", "dhcpd_ntp_2"} {
			if v, _ := fields[k].(string); v != "" && net.ParseIP(v) == nil {
				classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
				return
			}
		}
		if v, ok := fields["domain_name"].(string); ok && strings.ContainsAny(v, " ,") {
			classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
			return
		}
		if code := r.fakeIPv6InvalidLocked(id, updated); code != "" {
			classicErr(w, http.StatusBadRequest, code)
			return
		}
		if updated["purpose"] == "wan" {
			if code := fakeWANInvalid(updated); code != "" {
				classicErr(w, http.StatusBadRequest, code)
				return
			}
			for _, o := range r.networks {
				if o["_id"] != id && o["purpose"] == "wan" && o["wan_failover_priority"] != nil && o["wan_failover_priority"] == updated["wan_failover_priority"] {
					classicErr(w, http.StatusBadRequest, "api.err.WanFailOverPriorityAlreadyExists")
					return
				}
			}
		}
		updated["setting_preference"] = "manual" // as the web UI does on every save
		for k := range updated {
			n[k] = updated[k]
		}
		classicOK(w, []map[string]any{n})
		return
	}
	classicErr(w, http.StatusNotFound, "api.err.NotFound")
}

func (r *Router) userCollection(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	switch req.Method {
	case http.MethodGet:
		classicOK(w, r.clients)
	case http.MethodPost:
		var fields map[string]any
		_ = json.NewDecoder(req.Body).Decode(&fields)
		mac, _ := fields["mac"].(string)
		if hw, err := net.ParseMAC(mac); err != nil || len(hw) != 6 {
			classicErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
			return
		}
		for _, c := range r.clients {
			if c.MAC == mac {
				classicErr(w, http.StatusBadRequest, "api.err.MacUsed")
				return
			}
		}
		c := Client{ID: r.id(), MAC: mac}
		if !r.applyFields(w, &c, fields) {
			return
		}
		r.clients = append(r.clients, c)
		classicOK(w, []Client{c})
	default:
		classicErr(w, http.StatusMethodNotAllowed, "api.err.MethodNotAllowed")
	}
}

func (r *Router) userItem(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	id := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
	for i := range r.clients {
		if r.clients[i].ID != id {
			continue
		}
		if req.Method != http.MethodPut { // the real router has no DELETE here
			classicErr(w, http.StatusNotFound, "api.err.NotFound")
			return
		}
		var fields map[string]any
		_ = json.NewDecoder(req.Body).Decode(&fields)
		c := r.clients[i]
		if !r.applyFields(w, &c, fields) {
			return
		}
		r.clients[i] = c
		classicOK(w, []Client{c})
		return
	}
	classicErr(w, http.StatusNotFound, "api.err.NotFound")
}

// applyFields updates c from a request and applies the router's checks.
func (r *Router) applyFields(w http.ResponseWriter, c *Client, f map[string]any) bool {
	if v, ok := f["name"].(string); ok {
		c.Name = v
	}
	if v, ok := f["use_fixedip"].(bool); ok {
		c.UseFixedIP = v
	}
	if v, ok := f["fixed_ip"].(string); ok {
		c.FixedIP = v
	}
	if v, ok := f["network_id"].(string); ok {
		c.NetworkID = v
	}
	if v, ok := f["local_dns_record"].(string); ok {
		c.LocalDNSRecord = v
	}
	if v, ok := f["local_dns_record_enabled"].(bool); ok {
		c.LocalDNSRecordEnabled = v
	}
	if v, ok := f["note"].(string); ok {
		c.Note = v
	}
	if v, ok := f["noted"].(bool); ok && v {
		c.Noted = true // the real router keeps "noted" set once a note was added
	}
	if c.UseFixedIP {
		_, subnet, _ := net.ParseCIDR("192.168.1.0/24")
		ip := net.ParseIP(c.FixedIP)
		if ip == nil || !subnet.Contains(ip) {
			classicErr(w, http.StatusBadRequest, "api.err.InvalidFixedIP")
			return false
		}
		for _, o := range r.clients {
			if o.ID != c.ID && o.UseFixedIP && o.FixedIP == c.FixedIP {
				classicErr(w, http.StatusBadRequest, "api.err.DuplicateFixedIP")
				return false
			}
		}
	}
	if c.LocalDNSRecordEnabled {
		if !c.UseFixedIP {
			classicErr(w, http.StatusBadRequest, "api.err.LocalDnsRecordRequiresFixedIp")
			return false
		}
		for _, d := range r.dns {
			if strings.EqualFold(d.Key, c.LocalDNSRecord) {
				classicErr(w, http.StatusBadRequest, "api.err.Invalid") // what the real router says
				return false
			}
		}
	}
	return true
}

func (r *Router) stamgr(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	var body struct {
		Cmd  string   `json:"cmd"`
		MAC  string   `json:"mac"`
		MACs []string `json:"macs"`
	}
	_ = json.NewDecoder(req.Body).Decode(&body)
	switch body.Cmd {
	case "block-sta", "unblock-sta":
		// The real router accepts any value, creating a client entry for an
		// unknown (or invalid) MAC address.
		block := body.Cmd == "block-sta"
		for i := range r.clients {
			if r.clients[i].MAC == body.MAC {
				r.clients[i].Blocked = block
				classicOK(w, []Client{r.clients[i]})
				return
			}
		}
		c := Client{ID: r.id(), MAC: body.MAC, Blocked: block}
		r.clients = append(r.clients, c)
		classicOK(w, []Client{c})
		return
	case "kick-sta":
		classicErr(w, http.StatusBadRequest, "api.err.UnknownStation")
		return
	case "forget-sta":
	default:
		classicErr(w, http.StatusBadRequest, "api.err.InvalidCommand")
		return
	}
	var kept []Client
	var forgotten []Client
	for _, c := range r.clients {
		if contains(body.MACs, c.MAC) {
			forgotten = append(forgotten, c)
		} else {
			kept = append(kept, c)
		}
	}
	r.clients = kept
	classicOK(w, forgotten)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// staticJSON serves a fixed list, wrapped classic-style or as a bare list (v2).
func (r *Router) staticJSON(data []map[string]any, classic bool) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !r.authorised(w, req) {
			return
		}
		if classic {
			classicOK(w, data)
			return
		}
		writeJSON(w, http.StatusOK, data)
	}
}

// fakeWANInvalid mirrors the router's checks on an internet connection.
func fakeWANInvalid(n map[string]any) string {
	switch n["wan_type"] {
	case "pppoe":
		u, _ := n["wan_username"].(string)
		p, _ := n["x_wan_password"].(string)
		if u == "" || p == "" {
			return "api.err.InvalidWanPppoeCredentials"
		}
	case "static":
		if g, _ := n["wan_gateway"].(string); g == "" {
			return "api.err.StaticWanMustHaveGatewayField"
		}
		for _, k := range []string{"wan_ip", "wan_netmask", "wan_gateway"} {
			if v, _ := n[k].(string); net.ParseIP(v) == nil {
				return "api.err.InvalidPayload"
			}
		}
	case "dhcp":
	default:
		return "api.err.InvalidPayload"
	}
	if on, _ := n["wan_vlan_enabled"].(bool); on {
		v, _ := n["wan_vlan"].(float64)
		if v == 0 {
			return "api.err.MissingQosTag"
		}
		if v < 1 || v > 4094 {
			return "api.err.InvalidPayload"
		}
	}
	for _, k := range []string{"wan_dns1", "wan_dns2"} {
		if v, _ := n[k].(string); v != "" && net.ParseIP(v) == nil {
			return "api.err.InvalidPayload"
		}
	}
	return ""
}
