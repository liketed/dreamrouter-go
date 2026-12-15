package unifi

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// IPv6 on an internet connection and on the LAN.
//
// An internet connection gets IPv6 one of four ways (WANIPv6.Mode). With
// DHCPv6 the provider usually also delegates a prefix (e.g. a /56, room for
// 256 /64 networks); Delegation "pd" lets LAN networks take a /64 of it
// each. A LAN network (NetworkIPv6) then takes its /64 from a connection's
// delegated prefix (Type "pd"), picking which /64 by prefix ID, and
// advertises it to devices, which make their own addresses (SLAAC) or get
// them from the router's DHCPv6 server.
//
// The router's API doesn't report the delegated prefix itself, only
// addresses: the connection's own (WANLink.IPv6) and each LAN's /64
// (LANIPv6).

// Ways an internet connection gets IPv6 (WANIPv6.Mode).
const (
	IPv6Off    = "disabled"
	IPv6DHCPv6 = "dhcpv6" // the usual one, also for PPPoE; can delegate a prefix
	IPv6SLAAC  = "slaac"
	IPv6Static = "static"
)

// How a connection's IPv6 reaches the LAN (WANIPv6.Delegation).
const (
	DelegationPD     = "pd"             // LAN networks each take a /64 of the delegated prefix
	DelegationSingle = "single_network" // one network gets the connection's /64
	DelegationNone   = "none"
)

// WANIPv6 is an internet connection's IPv6 settings, part of WAN.
type WANIPv6 struct {
	Mode       string `json:"wan_type_v6"`              // IPv6Off, IPv6DHCPv6, IPv6SLAAC or IPv6Static
	Delegation string `json:"ipv6_wan_delegation_type"` // DelegationPD, DelegationSingle or DelegationNone
	// The prefix size to ask the provider for, 48 to 64, unless
	// PDSizeAuto (take what it gives). It is only a request: the provider
	// may delegate another size, and the router doesn't report what it got.
	PDSizeAuto bool   `json:"wan_dhcpv6_pd_size_auto"`
	PDSize     Number `json:"wan_dhcpv6_pd_size"`
	// DNS servers for the router itself over IPv6: "auto" (from the
	// provider) or "manual" (IPv6DNS1, IPv6DNS2).
	IPv6DNSPreference string `json:"wan_ipv6_dns_preference"`
	IPv6DNS1          string `json:"wan_ipv6_dns1"`
	IPv6DNS2          string `json:"wan_ipv6_dns2"`
	// Static only.
	IPv6Address   string `json:"wan_ipv6"`
	IPv6PrefixLen Number `json:"wan_prefixlen"`
	IPv6Gateway   string `json:"wan_gateway_v6"`
}

// IPv6On reports whether the connection has IPv6.
func (v WANIPv6) IPv6On() bool { return v.Mode != "" && v.Mode != IPv6Off }

// IPv6DNS returns the manual IPv6 DNS servers, or nil for the provider's.
func (v WANIPv6) IPv6DNS() []string {
	if v.IPv6DNSPreference != "manual" {
		return nil
	}
	return nonEmpty(v.IPv6DNS1, v.IPv6DNS2)
}

// Fields returns the API fields that set these IPv6 settings, for UpdateWAN.
// IPv6Off also turns delegation off.
func (v WANIPv6) Fields() map[string]any {
	mode := v.Mode
	if mode == "" {
		mode = IPv6Off
	}
	f := map[string]any{"wan_type_v6": mode}
	deleg := v.Delegation
	if deleg == "" || mode == IPv6Off {
		deleg = DelegationNone
	}
	f["ipv6_wan_delegation_type"] = deleg
	if mode == IPv6DHCPv6 {
		f["wan_dhcpv6_pd_size_auto"] = v.PDSizeAuto || v.PDSize == 0
		if !v.PDSizeAuto && v.PDSize != 0 {
			f["wan_dhcpv6_pd_size"] = int(v.PDSize)
		}
	}
	if mode == IPv6Static {
		f["wan_ipv6"], f["wan_prefixlen"], f["wan_gateway_v6"] = v.IPv6Address, int(v.IPv6PrefixLen), v.IPv6Gateway
	}
	if dns := v.IPv6DNS(); len(dns) > 0 {
		f["wan_ipv6_dns_preference"] = "manual"
		f["wan_ipv6_dns1"], f["wan_ipv6_dns2"] = at(dns, 0), at(dns, 1)
	} else {
		f["wan_ipv6_dns_preference"] = "auto"
	}
	return f
}

func at(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return ""
}

// WANInterfaceName is how LAN networks name an internet connection
// (NetworkIPv6.PDInterface): "WAN" is "wan", "WAN2" is "wan2".
func WANInterfaceName(networkGroup string) string { return strings.ToLower(networkGroup) }

// Ways a LAN network gets IPv6 (NetworkIPv6.Type).
const (
	LANIPv6None   = "none"
	LANIPv6PD     = "pd"             // a /64 of a connection's delegated prefix
	LANIPv6Static = "static"         // a fixed /64 (IPv6Subnet)
	LANIPv6Single = "single_network" // the connection's own /64 (DelegationSingle)
)

// NetworkIPv6 is a LAN network's IPv6 settings, part of Network.
type NetworkIPv6 struct {
	IPv6Type string `json:"ipv6_interface_type"` // LANIPv6None, LANIPv6PD, LANIPv6Static or LANIPv6Single
	// PDInterface is the connection whose delegated prefix it uses: "wan",
	// "wan2", … (WANInterfaceName).
	PDInterface string `json:"ipv6_pd_interface"`
	// Which /64 of the delegated prefix: the router picks one if
	// PDPrefixIDAuto, else PDPrefixID (hex, e.g. "0", "1a").
	PDPrefixIDAuto bool     `json:"ipv6_pd_auto_prefixid_enabled"`
	PDPrefixID     PrefixID `json:"ipv6_pd_prefixid"`
	// How devices get addresses: "slaac" (they make their own) or "dhcpv6".
	IPv6Assignment string `json:"ipv6_client_address_assignment"`
	// Router advertisements, which devices need for IPv6, and their
	// priority ("high", "medium", "low").
	IPv6RA         bool   `json:"ipv6_ra_enabled"`
	IPv6RAPriority string `json:"ipv6_ra_priority"`
	// IPv6Subnet is the network's /64 for LANIPv6Static, e.g.
	// "2001:db8:0:1::1/64".
	IPv6Subnet string `json:"ipv6_subnet"`
}

// IPv6On reports whether the network has IPv6.
func (v NetworkIPv6) IPv6On() bool { return v.IPv6Type != "" && v.IPv6Type != LANIPv6None }

// Fields returns the API fields that set these IPv6 settings, for
// UpdateNetwork. A network with IPv6 gets router advertisements, and SLAAC
// unless IPv6Assignment says otherwise.
func (v NetworkIPv6) Fields() map[string]any {
	t := v.IPv6Type
	if t == "" {
		t = LANIPv6None
	}
	f := map[string]any{"ipv6_interface_type": t}
	if t == LANIPv6None {
		return f
	}
	assign := v.IPv6Assignment
	if assign == "" {
		assign = "slaac"
	}
	prio := v.IPv6RAPriority
	if prio == "" {
		prio = "high"
	}
	f["ipv6_client_address_assignment"], f["ipv6_ra_enabled"], f["ipv6_ra_priority"] = assign, true, prio
	switch t {
	case LANIPv6PD:
		f["ipv6_pd_interface"] = v.PDInterface
		f["ipv6_pd_auto_prefixid_enabled"] = v.PDPrefixIDAuto
		if !v.PDPrefixIDAuto {
			f["ipv6_pd_prefixid"] = string(v.PDPrefixID)
		}
	case LANIPv6Static:
		f["ipv6_subnet"] = v.IPv6Subnet
	}
	return f
}

// PrefixID is which /64 of a delegated prefix a network uses, in hex as
// the web UI shows it ("0", "1", "1a"). The router reports it as a number
// in its live state and as a string in settings; both decode.
type PrefixID string

func (p *PrefixID) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "null" {
		s = ""
	}
	if n, err := strconv.Atoi(s); err == nil && !strings.HasPrefix(string(b), `"`) {
		s = strconv.FormatInt(int64(n), 16) // a number: the live state's decimal
	}
	*p = PrefixID(strings.ToLower(s))
	return nil
}

// Int returns the prefix ID as a number, or -1 if it isn't one.
func (p PrefixID) Int() int {
	n, err := strconv.ParseUint(string(p), 16, 16)
	if err != nil || p == "" {
		return -1
	}
	return int(n)
}

// Number is a whole number the router may send as a number, a string or
// "" (0).
type Number int

func (n *Number) UnmarshalJSON(b []byte) error {
	var v flexInt
	if err := v.UnmarshalJSON(b); err != nil {
		return err
	}
	*n = Number(v)
	return nil
}

// LANIPv6 is a LAN network's live IPv6: the /64 it has now, from the
// router's own state.
type LANIPv6 struct {
	NetworkID string
	Name      string
	Subnets   []string // the router's address with the prefix length, e.g. "2001:db8:1200::1/64"
	PrefixID  PrefixID // which /64 of the delegated prefix (live, also when picked automatically)
	From      string   // the connection whose prefix it is: "wan", "wan2", …
}

type rawNetworkTable struct {
	ID          string   `json:"_id"`
	Name        string   `json:"name"`
	Subnets     []string `json:"ipv6_subnets"`
	PrefixID    PrefixID `json:"ipv6_pd_prefixid"`
	PDInterface string   `json:"ipv6_pd_interface"`
	Type        string   `json:"ipv6_interface_type"`
}

// IPv6Status returns the live IPv6 of the router's internet connections
// (by network group, "WAN", "WAN2") and LAN networks. Connections and
// networks without IPv6 are left out.
func (c *Client) IPv6Status(ctx context.Context) (map[string][]string, []LANIPv6, error) {
	var devices []rawDevice
	if err := c.classicGet(ctx, "/stat/device", &devices); err != nil {
		return nil, nil, err
	}
	wans := map[string][]string{}
	var lans []LANIPv6
	for _, d := range devices {
		if !d.isGateway() {
			continue
		}
		for group, p := range map[string]rawPort{"WAN": d.WAN1, "WAN2": d.WAN2} {
			if g := globalIPv6(p.IPv6); len(g) > 0 {
				wans[group] = g
			}
		}
		for _, n := range d.NetworkTable {
			if len(n.Subnets) == 0 {
				continue
			}
			lans = append(lans, LANIPv6{NetworkID: n.ID, Name: n.Name, Subnets: n.Subnets, PrefixID: n.PrefixID, From: n.PDInterface})
		}
	}
	return wans, lans, nil
}

// globalIPv6 drops link-local addresses (fe80::/10).
func globalIPv6(addrs []string) []string {
	var out []string
	for _, a := range addrs {
		if l := strings.ToLower(a); !strings.HasPrefix(l, "fe8") && !strings.HasPrefix(l, "fe9") &&
			!strings.HasPrefix(l, "fea") && !strings.HasPrefix(l, "feb") && a != "" {
			out = append(out, a)
		}
	}
	return out
}

// String describes the settings in a few words, e.g. "DHCPv6, prefix
// delegation (size auto)".
func (v WANIPv6) String() string {
	switch v.Mode {
	case "", IPv6Off:
		return "off"
	case IPv6Static:
		return fmt.Sprintf("static %s/%d via %s", v.IPv6Address, v.IPv6PrefixLen, v.IPv6Gateway)
	}
	s := map[string]string{IPv6DHCPv6: "DHCPv6", IPv6SLAAC: "SLAAC"}[v.Mode]
	if s == "" {
		s = v.Mode
	}
	switch v.Delegation {
	case DelegationPD:
		size := "auto"
		if !v.PDSizeAuto && v.PDSize != 0 {
			size = fmt.Sprintf("/%d", v.PDSize)
		}
		s += fmt.Sprintf(", prefix delegation (size %s)", size)
	case DelegationSingle:
		s += ", to a single network"
	}
	return s
}
