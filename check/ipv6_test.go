package check

import (
	"strings"
	"testing"

	"github.com/liketed/dreamrouter-go/unifi"
)

func TestWANIPv6(t *testing.T) {
	ok := []unifi.WANIPv6{
		{},
		{Mode: unifi.IPv6Off},
		{Mode: unifi.IPv6DHCPv6, Delegation: unifi.DelegationPD, PDSizeAuto: true},
		{Mode: unifi.IPv6DHCPv6, Delegation: unifi.DelegationPD, PDSize: 56},
		{Mode: unifi.IPv6SLAAC},
		{Mode: unifi.IPv6Static, IPv6Address: "2001:db8::2", IPv6PrefixLen: 64, IPv6Gateway: "2001:db8::1"},
		{Mode: unifi.IPv6DHCPv6, IPv6DNSPreference: "manual", IPv6DNS1: "2606:4700:4700::1111"},
	}
	for _, v := range ok {
		if err := WANIPv6(&v); err != nil {
			t.Errorf("%+v: %v", v, err)
		}
	}
	bad := map[string]unifi.WANIPv6{
		"must be dhcpv6, slaac":      {Mode: "pppoe6"},
		"/47 must be from /48":       {Mode: unifi.IPv6DHCPv6, Delegation: unifi.DelegationPD, PDSize: 47},
		"needs IPv6 by DHCPv6":       {Mode: unifi.IPv6SLAAC, Delegation: unifi.DelegationPD},
		"static IPv6 address":        {Mode: unifi.IPv6Static, IPv6Address: "192.0.2.1", IPv6PrefixLen: 64, IPv6Gateway: "2001:db8::1"},
		"prefix length 0":            {Mode: unifi.IPv6Static, IPv6Address: "2001:db8::2", IPv6Gateway: "2001:db8::1"},
		"static IPv6 gateway":        {Mode: unifi.IPv6Static, IPv6Address: "2001:db8::2", IPv6PrefixLen: 64},
		"one or two servers":         {Mode: unifi.IPv6DHCPv6, IPv6DNSPreference: "manual"},
		`"1.1.1.1" is not an IPv6`:   {Mode: unifi.IPv6DHCPv6, IPv6DNSPreference: "manual", IPv6DNS1: "1.1.1.1"},
		"must be pd, single_network": {Mode: unifi.IPv6DHCPv6, Delegation: "all"},
	}
	for want, v := range bad {
		if err := WANIPv6(&v); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", v, err, want)
		}
	}
}

func TestNetworkIPv6(t *testing.T) {
	wans := []unifi.WAN{
		{Name: "Internet 1", NetworkGroup: "WAN", WANIPv6: unifi.WANIPv6{Mode: unifi.IPv6Off}},
		{Name: "Internet 2", NetworkGroup: "WAN2", WANIPv6: unifi.WANIPv6{Mode: unifi.IPv6DHCPv6, Delegation: unifi.DelegationPD, PDSize: 60}},
	}
	nets := []unifi.Network{
		{ID: "lan", Name: "Default"},
		{ID: "iot", Name: "IoT", NetworkIPv6: unifi.NetworkIPv6{IPv6Type: unifi.LANIPv6PD, PDInterface: "wan2", PDPrefixID: "1"}},
	}
	pd := func(iface, id string, auto bool) unifi.NetworkIPv6 {
		return unifi.NetworkIPv6{IPv6Type: unifi.LANIPv6PD, PDInterface: iface, PDPrefixID: unifi.PrefixID(id), PDPrefixIDAuto: auto}
	}
	v := pd("wan2", "0A", false)
	if err := NetworkIPv6(&v, "lan", nets, wans); err != nil || v.PDPrefixID != "a" {
		t.Fatalf("prefix ID 0A: %v, normalised %q", err, v.PDPrefixID)
	}
	for _, v := range []unifi.NetworkIPv6{pd("wan2", "", true), {}, {IPv6Type: unifi.LANIPv6Static, IPv6Subnet: "2001:db8:0:5::1/64"}} {
		if err := NetworkIPv6(&v, "lan", nets, wans); err != nil {
			t.Errorf("%+v: %v", v, err)
		}
	}
	// The network's own prefix ID is no clash.
	v = pd("wan2", "1", false)
	if err := NetworkIPv6(&v, "iot", nets, wans); err != nil {
		t.Errorf("own prefix ID: %v", err)
	}
	bad := map[string]unifi.NetworkIPv6{
		"Internet 1 doesn't get IPv6 by DHCPv6": pd("wan", "0", false),
		`no internet connection "wan3"`:         pd("wan3", "0", false),
		"IoT already uses prefix ID 1":          pd("wan2", "1", false),
		"doesn't fit Internet 2's /60 (0 to f)": pd("wan2", "10", false),
		"must be hex":                           pd("wan2", "zz", false),
		"must be a /64":                         {IPv6Type: unifi.LANIPv6Static, IPv6Subnet: "2001:db8::1/56"},
		"must be slaac or dhcpv6":               {IPv6Type: unifi.LANIPv6Single, IPv6Assignment: "manual"},
	}
	for want, v := range bad {
		if err := NetworkIPv6(&v, "lan", nets, wans); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", v, err, want)
		}
	}
	// Delegation off.
	wans[1].Delegation = unifi.DelegationNone
	v = pd("wan2", "", true)
	if err := NetworkIPv6(&v, "lan", nets, wans); err == nil || !strings.Contains(err.Error(), "doesn't delegate its prefix") {
		t.Errorf("no delegation: %v", err)
	}
	if users := IPv6Users(wans[1], nets); len(users) != 1 || users[0] != "IoT" {
		t.Errorf("IPv6Users = %v", users)
	}
}
