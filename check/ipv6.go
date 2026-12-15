package check

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/liketed/dreamrouter-go/unifi"
)

// WANIPv6 checks an internet connection's IPv6 settings: the mode, a prefix
// size from 48 to 64 (or automatic), delegation only with DHCPv6 (the
// router delegates prefixes it gets by DHCPv6), a static address, prefix
// length and gateway, and manual DNS servers that are IPv6 addresses.
func WANIPv6(v *unifi.WANIPv6) error {
	switch v.Mode {
	case "", unifi.IPv6Off:
		return nil
	case unifi.IPv6DHCPv6, unifi.IPv6SLAAC:
	case unifi.IPv6Static:
		if _, err := ipv6Addr(v.IPv6Address); err != nil {
			return fmt.Errorf("static IPv6 address: %w", err)
		}
		if v.IPv6PrefixLen < 1 || v.IPv6PrefixLen > 128 {
			return fmt.Errorf("static IPv6 prefix length %d must be from 1 to 128", v.IPv6PrefixLen)
		}
		if _, err := ipv6Addr(v.IPv6Gateway); err != nil {
			return fmt.Errorf("static IPv6 gateway: %w", err)
		}
	default:
		return fmt.Errorf("IPv6 mode %q must be dhcpv6, slaac, static or off", v.Mode)
	}
	switch v.Delegation {
	case "", unifi.DelegationNone:
	case unifi.DelegationPD:
		if v.Mode != unifi.IPv6DHCPv6 {
			return fmt.Errorf("prefix delegation needs IPv6 by DHCPv6, not %s", v.Mode)
		}
		if !v.PDSizeAuto && v.PDSize != 0 && (v.PDSize < 48 || v.PDSize > 64) {
			return fmt.Errorf("prefix size /%d must be from /48 to /64", v.PDSize)
		}
	case unifi.DelegationSingle:
	default:
		return fmt.Errorf("delegation %q must be pd, single_network or none", v.Delegation)
	}
	if v.IPv6DNSPreference == "manual" {
		dns := v.IPv6DNS()
		if len(dns) == 0 || len(dns) > 2 {
			return fmt.Errorf("manual IPv6 DNS needs one or two servers")
		}
		for _, d := range dns {
			if _, err := ipv6Addr(d); err != nil {
				return fmt.Errorf("IPv6 DNS server: %w", err)
			}
		}
	}
	return nil
}

func ipv6Addr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is6() || a.Is4In6() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv6 address", s)
	}
	return a, nil
}

// NetworkIPv6 checks a LAN network's IPv6 settings against the router's
// internet connections and other networks:
//
//   - with a delegated prefix (pd), the connection exists, gets IPv6 by
//     DHCPv6 and delegates its prefix (the router refuses otherwise:
//     api.err.PdRequiresDhcpv6Wan);
//   - a prefix ID is hex and fits the prefix size, if the connection asks
//     for a fixed size (0 to ff for a /56, 0 to f for a /60, 0 for a /64);
//   - no other network on the same connection has the same prefix ID
//     (api.err.PdPrefixIdUsed);
//   - a static subnet is an IPv6 /64.
//
// id is the network's own ID, so it doesn't clash with itself. The prefix
// ID is normalised to lower case without leading zeros.
func NetworkIPv6(v *unifi.NetworkIPv6, id string, networks []unifi.Network, wans []unifi.WAN) error {
	switch v.IPv6Type {
	case "", unifi.LANIPv6None:
		return nil
	case unifi.LANIPv6PD:
	case unifi.LANIPv6Static:
		p, err := netip.ParsePrefix(strings.TrimSpace(v.IPv6Subnet))
		if err != nil || !p.Addr().Is6() || p.Bits() != 64 {
			return fmt.Errorf("static IPv6 subnet %q must be a /64, e.g. 2001:db8:0:1::1/64", v.IPv6Subnet)
		}
		return assignment(v)
	case unifi.LANIPv6Single:
		return assignment(v)
	default:
		return fmt.Errorf("IPv6 type %q must be pd, static, single_network or none", v.IPv6Type)
	}

	var wan *unifi.WAN
	for i := range wans {
		if unifi.WANInterfaceName(wans[i].NetworkGroup) == v.PDInterface {
			wan = &wans[i]
		}
	}
	if wan == nil {
		var names []string
		for _, w := range wans {
			names = append(names, unifi.WANInterfaceName(w.NetworkGroup)+" ("+w.Name+")")
		}
		return fmt.Errorf("no internet connection %q; the router has %s", v.PDInterface, strings.Join(names, ", "))
	}
	if wan.Mode != unifi.IPv6DHCPv6 {
		return fmt.Errorf("%s doesn't get IPv6 by DHCPv6 (it is %s); turn that on first", wan.Name, wan.WANIPv6)
	}
	if wan.Delegation != unifi.DelegationPD {
		return fmt.Errorf("%s doesn't delegate its prefix to networks; turn prefix delegation on first", wan.Name)
	}
	if !v.PDPrefixIDAuto {
		n := v.PDPrefixID.Int()
		if n < 0 {
			return fmt.Errorf("prefix ID %q must be hex, e.g. 0, 1 or 1a", string(v.PDPrefixID))
		}
		if size := int(wan.PDSize); !wan.PDSizeAuto && size >= 48 && size <= 64 {
			if max := 1<<(64-size) - 1; n > max {
				return fmt.Errorf("prefix ID %x doesn't fit %s's /%d (0 to %x)", n, wan.Name, size, max)
			}
		} else if n > 0xffff {
			return fmt.Errorf("prefix ID %x is too large", n)
		}
		v.PDPrefixID = unifi.PrefixID(fmt.Sprintf("%x", n))
		for _, o := range networks {
			if o.ID != id && o.IPv6Type == unifi.LANIPv6PD && o.PDInterface == v.PDInterface && !o.PDPrefixIDAuto && o.PDPrefixID.Int() == n {
				return fmt.Errorf("%s already uses prefix ID %x on %s", o.Name, n, wan.Name)
			}
		}
	}
	return assignment(v)
}

func assignment(v *unifi.NetworkIPv6) error {
	switch v.IPv6Assignment {
	case "", "slaac", "dhcpv6":
	default:
		return fmt.Errorf("address assignment %q must be slaac or dhcpv6", v.IPv6Assignment)
	}
	switch v.IPv6RAPriority {
	case "", "high", "medium", "low":
	default:
		return fmt.Errorf("router advertisement priority %q must be high, medium or low", v.IPv6RAPriority)
	}
	return nil
}

// IPv6Users returns the names of the networks that take their IPv6 from
// this internet connection's delegated prefix: turning its IPv6 or
// delegation off would leave them without.
func IPv6Users(wan unifi.WAN, networks []unifi.Network) []string {
	var names []string
	for _, n := range networks {
		if n.IPv6Type == unifi.LANIPv6PD && n.PDInterface == unifi.WANInterfaceName(wan.NetworkGroup) {
			names = append(names, n.Name)
		}
	}
	sort.Strings(names)
	return names
}
