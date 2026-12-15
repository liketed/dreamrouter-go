package fakerouter

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// IPv6, as the router does it: an internet connection with DHCPv6 gets a
// delegated prefix (here a documentation /56 per connection), and LAN
// networks set to "pd" take a /64 of it by prefix ID, picked in order when
// automatic. The router reports the connection's address (the prefix's
// first) in stat/device wanN.ipv6 and each LAN's /64 in network_table.

// FakeIPv6Prefix is the /56 a connection's "provider" delegates.
var FakeIPv6Prefix = map[string]string{"WAN": "2001:db8:1100", "WAN2": "2001:db8:2200"}

func (r *Router) wanByIfaceLocked(iface string) map[string]any {
	for _, n := range r.networks {
		if g, _ := n["wan_networkgroup"].(string); n["purpose"] == "wan" && strings.ToLower(g) == iface {
			return n
		}
	}
	return nil
}

// wanIPv6Locked is a connection's IPv6 addresses while it is up with DHCPv6.
func (r *Router) wanIPv6Locked(group string, up bool) []string {
	for _, n := range r.networks {
		if n["purpose"] == "wan" && n["wan_networkgroup"] == group && n["wan_type_v6"] == "dhcpv6" && up {
			return []string{FakeIPv6Prefix[group] + "::", "fe80::a67b:2cff:fe99:8201"}
		}
	}
	return nil
}

// prefixIDsLocked gives each network with "pd" its prefix ID: its own, or
// for automatic ones the lowest the connection's others don't use.
func (r *Router) prefixIDsLocked() map[string]int {
	ids := map[string]int{}
	used := map[string]map[int]bool{}
	var auto []map[string]any
	for _, n := range r.networks {
		if n["ipv6_interface_type"] != "pd" {
			continue
		}
		iface, _ := n["ipv6_pd_interface"].(string)
		if used[iface] == nil {
			used[iface] = map[int]bool{}
		}
		if a, _ := n["ipv6_pd_auto_prefixid_enabled"].(bool); a {
			auto = append(auto, n)
			continue
		}
		id := hexID(n["ipv6_pd_prefixid"])
		ids[n["_id"].(string)], used[iface][id] = id, true
	}
	for _, n := range auto {
		iface, _ := n["ipv6_pd_interface"].(string)
		id := 0
		for used[iface][id] {
			id++
		}
		ids[n["_id"].(string)], used[iface][id] = id, true
	}
	return ids
}

// lanSubnet is the router's address on a /64 of a connection's prefix, as
// the router writes it, e.g. 2001:db8:2200:1::1/64.
func lanSubnet(group string, id int) string {
	a := netip.MustParseAddr(FakeIPv6Prefix[group] + "::").As16()
	a[7] = byte(id) // the /56's last 8 bits pick the /64
	a[15] = 1
	return netip.AddrFrom16(a).String() + "/64"
}

func hexID(v any) int {
	s := fmt.Sprint(v)
	if f, ok := v.(float64); ok {
		return int(f)
	}
	n, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		return -1
	}
	return int(n)
}

// networkTableLocked is stat/device's network_table: each LAN network with
// its live IPv6.
func (r *Router) networkTableLocked() []map[string]any {
	ids := r.prefixIDsLocked()
	var out []map[string]any
	for _, n := range r.networks {
		if n["purpose"] == "wan" || n["purpose"] == "remote-user-vpn" {
			continue
		}
		e := map[string]any{"_id": n["_id"], "name": n["name"], "purpose": n["purpose"], "ipv6_interface_type": n["ipv6_interface_type"]}
		if n["ipv6_interface_type"] == "pd" {
			iface, _ := n["ipv6_pd_interface"].(string)
			e["ipv6_pd_interface"] = iface
			if w := r.wanByIfaceLocked(iface); w != nil {
				group, _ := w["wan_networkgroup"].(string)
				if _, up := r.wanUpLocked(group); up && w["wan_type_v6"] == "dhcpv6" {
					id := ids[n["_id"].(string)]
					e["ipv6_pd_prefixid"] = id // a number in the live state
					e["ipv6_subnets"] = []string{lanSubnet(group, id)}
				}
			}
		}
		out = append(out, e)
	}
	return out
}

// fakeIPv6InvalidLocked is the router's IPv6 checks on a network update,
// with its error codes. The code for turning a connection's IPv6 off while
// a network uses its prefix is assumed: the real router's wasn't observed.
func (r *Router) fakeIPv6InvalidLocked(id string, n map[string]any) string {
	if n["purpose"] == "wan" {
		switch n["wan_type_v6"] {
		case nil, "", "disabled", "dhcpv6", "slaac", "static":
		default:
			return "api.err.InvalidPayload"
		}
		if auto, _ := n["wan_dhcpv6_pd_size_auto"].(bool); !auto {
			if s, ok := n["wan_dhcpv6_pd_size"].(float64); ok && (s < 48 || s > 64) {
				return "api.err.InvalidWanPdSize"
			}
		}
		if n["wan_type_v6"] != "dhcpv6" || n["ipv6_wan_delegation_type"] != "pd" {
			g, _ := n["wan_networkgroup"].(string)
			for _, o := range r.networks {
				if o["ipv6_interface_type"] == "pd" && o["ipv6_pd_interface"] == strings.ToLower(g) {
					return "api.err.WanPdPrefixIdUsedInNetworkConf"
				}
			}
		}
		return ""
	}
	switch n["ipv6_interface_type"] {
	case nil, "", "none", "static", "single_network":
		return ""
	case "pd":
	default:
		return "api.err.InvalidPayload"
	}
	iface, _ := n["ipv6_pd_interface"].(string)
	w := r.wanByIfaceLocked(iface)
	if w == nil || w["wan_type_v6"] != "dhcpv6" {
		return "api.err.PdRequiresDhcpv6Wan"
	}
	if w["ipv6_wan_delegation_type"] != "pd" {
		return "api.err.PdRequiresAssignedDhcpv6Wan"
	}
	if auto, _ := n["ipv6_pd_auto_prefixid_enabled"].(bool); auto {
		return ""
	}
	pid := hexID(n["ipv6_pd_prefixid"])
	if pid < 0 || pid > 0xff { // the fake's provider delegates a /56
		return "api.err.PdPrefixIdInvalid"
	}
	for _, o := range r.networks {
		if o["_id"] != id && o["ipv6_interface_type"] == "pd" && o["ipv6_pd_interface"] == iface {
			if a, _ := o["ipv6_pd_auto_prefixid_enabled"].(bool); !a && hexID(o["ipv6_pd_prefixid"]) == pid {
				return "api.err.PdPrefixIdUsed"
			}
		}
	}
	return ""
}
