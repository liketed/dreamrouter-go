package unifi_test

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/liketed/dreamrouter-go/fakerouter"
	"github.com/liketed/dreamrouter-go/unifi"
)

func TestIPv6(t *testing.T) {
	r := fakerouter.New()
	defer r.Close()
	r.AddWAN2()
	r.SetPortLink("eth4", true) // Internet 2 up; Internet 1 (eth3) too
	c := newClient(t, r, nil)
	ctx := context.Background()
	wanByGroup := func(g string) unifi.WAN {
		ws, err := c.ListWANs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range ws {
			if w.NetworkGroup == g {
				return w
			}
		}
		t.Fatalf("no %s", g)
		return unifi.WAN{}
	}
	lan := func() unifi.Network {
		ns, _ := c.ListNetworks(ctx)
		for _, n := range ns {
			if n.Name == "Default" {
				return n
			}
		}
		t.Fatal("no Default")
		return unifi.Network{}
	}
	w2 := wanByGroup("WAN2")
	if w2.IPv6On() || w2.WANIPv6.String() != "off" {
		t.Fatalf("IPv6 on out of the box: %+v", w2.WANIPv6)
	}

	// A LAN can't use a prefix before the connection gets one.
	pd := unifi.NetworkIPv6{IPv6Type: unifi.LANIPv6PD, PDInterface: "wan2", PDPrefixIDAuto: true}
	if _, err := c.UpdateNetwork(ctx, lan().ID, pd.Fields()); !unifi.HasCode(err, unifi.CodePDRequiresDHCPv6WAN) ||
		!strings.Contains(err.Error(), "only if the connection gets IPv6 by DHCPv6") {
		t.Fatalf("LAN before WAN: %v", err)
	}

	on := unifi.WANIPv6{Mode: unifi.IPv6DHCPv6, Delegation: unifi.DelegationPD, PDSizeAuto: true}
	if _, err := c.UpdateWAN(ctx, w2.ID, on.Fields()); err != nil {
		t.Fatal(err)
	}
	w2 = wanByGroup("WAN2")
	if w2.Mode != unifi.IPv6DHCPv6 || w2.Delegation != unifi.DelegationPD || !w2.PDSizeAuto || w2.WANIPv6.String() != "DHCPv6, prefix delegation (size auto)" {
		t.Fatalf("after on: %+v", w2.WANIPv6)
	}
	if _, err := c.UpdateWAN(ctx, w2.ID, unifi.WANIPv6{Mode: unifi.IPv6DHCPv6, Delegation: unifi.DelegationPD, PDSize: 40}.Fields()); !unifi.HasCode(err, unifi.CodeInvalidWANPDSize) {
		t.Fatalf("pd size 40: %v", err)
	}

	if _, err := c.UpdateNetwork(ctx, lan().ID, pd.Fields()); err != nil {
		t.Fatal(err)
	}
	n := lan()
	if !n.IPv6On() || n.IPv6Type != unifi.LANIPv6PD || n.PDInterface != "wan2" || !n.IPv6RA || n.IPv6Assignment != "slaac" {
		t.Fatalf("LAN after: %+v", n.NetworkIPv6)
	}

	wans, lans, err := c.IPv6Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(wans["WAN2"], ","); got != "2001:db8:2200::" || len(wans["WAN"]) != 0 {
		t.Fatalf("WAN IPv6 = %v", wans)
	}
	if len(lans) != 1 || lans[0].Name != "Default" || strings.Join(lans[0].Subnets, ",") != "2001:db8:2200::1/64" || lans[0].PrefixID != "0" || lans[0].From != "wan2" {
		t.Fatalf("LAN IPv6 = %+v", lans)
	}
	s, _ := c.GetStatus(ctx)
	for _, l := range s.WANs {
		if l.NetworkGroup == "WAN2" && strings.Join(l.IPv6, ",") != "2001:db8:2200::" {
			t.Fatalf("status WANs = %+v", s.WANs)
		}
	}

	// A second network with a fixed prefix ID; the same ID again is refused.
	mk := func(name string, vlan int) string {
		n, err := c.CreateNetwork(ctx, unifi.NetworkSpec{Name: name, VLAN: vlan, Subnet: "192.168." + itoa(vlan) + ".1/24",
			DHCPStart: "192.168." + itoa(vlan) + ".6", DHCPStop: "192.168." + itoa(vlan) + ".254"})
		if err != nil {
			t.Fatal(err)
		}
		return n.ID
	}
	id := mk("IoT", 30)
	fixed := unifi.NetworkIPv6{IPv6Type: unifi.LANIPv6PD, PDInterface: "wan2", PDPrefixID: "1a"}
	if _, err := c.UpdateNetwork(ctx, id, fixed.Fields()); err != nil {
		t.Fatal(err)
	}
	other := mk("Guest", 40)
	if _, err := c.UpdateNetwork(ctx, other, fixed.Fields()); !unifi.HasCode(err, unifi.CodePDPrefixIDUsed) {
		t.Fatalf("same prefix ID: %v", err)
	}
	_, lans, _ = c.IPv6Status(ctx)
	for _, l := range lans {
		if l.Name == "IoT" && (l.PrefixID != "1a" || strings.Join(l.Subnets, ",") != "2001:db8:2200:1a::1/64") {
			t.Fatalf("IoT = %+v", l)
		}
	}

	// Turning the connection's IPv6 off while networks use it is refused.
	if _, err := c.UpdateWAN(ctx, w2.ID, unifi.WANIPv6{Mode: unifi.IPv6Off}.Fields()); err == nil {
		t.Fatal("WAN IPv6 off with networks on it")
	}
	for _, nid := range []string{lan().ID, id} {
		if _, err := c.UpdateNetwork(ctx, nid, unifi.NetworkIPv6{}.Fields()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.UpdateWAN(ctx, w2.ID, unifi.WANIPv6{Mode: unifi.IPv6Off}.Fields()); err != nil {
		t.Fatal(err)
	}
	if w := wanByGroup("WAN2"); w.IPv6On() || w.Delegation != unifi.DelegationNone {
		t.Fatalf("after off: %+v", w.WANIPv6)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// The router reports the prefix ID as a number in its live state and as a
// hex string in settings.
func TestPrefixIDDecoding(t *testing.T) {
	for in, want := range map[string]unifi.PrefixID{`0`: "0", `26`: "1a", `"1A"`: "1a", `""`: "", `null`: ""} {
		var p unifi.PrefixID
		if err := json.Unmarshal([]byte(in), &p); err != nil || p != want {
			t.Errorf("%s: %q %v, want %q", in, p, err, want)
		}
	}
	if unifi.PrefixID("ff").Int() != 255 || unifi.PrefixID("").Int() != -1 {
		t.Error("Int")
	}
}
