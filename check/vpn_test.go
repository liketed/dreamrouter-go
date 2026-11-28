package check

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/liketed/dreamrouter-go/unifi"
)

func TestL2TPServer(t *testing.T) {
	nets := []unifi.Network{
		{ID: "lan", Name: "Default", Purpose: "corporate", Subnet: "192.168.1.1/24"},
		{ID: "iot", Name: "IoT", Purpose: "corporate", Subnet: "192.168.20.1/24"},
		{ID: "wan", Name: "Internet 1", Purpose: "wan"},
	}
	key := "0123456789abcdefXYZ"
	s := unifi.L2TPServerSpec{Name: " L2TP ", Subnet: " 192.168.3.1/24 ", PreSharedKey: key, Interface: "WAN", DNS: []string{"1.1.1.1"}}
	if err := L2TPServer(&s, "", nets, nil); err != nil || s.Name != "L2TP" || s.Subnet != "192.168.3.1/24" || s.Interface != "wan" {
		t.Fatalf("L2TPServer: %+v %v", s, err)
	}
	existing := []unifi.VPNServer{{ID: "vpn", Name: "L2TP", VPNType: unifi.VPNTypeL2TP, Subnet: "192.168.3.1/24"}}
	withVPN := append(append([]unifi.Network{}, nets...), unifi.Network{ID: "vpn", Name: "L2TP", Purpose: "remote-user-vpn", Subnet: "192.168.3.1/24"})
	same := unifi.L2TPServerSpec{Name: "L2TP", Subnet: "192.168.3.1/24", PreSharedKey: key}
	if err := L2TPServer(&same, "vpn", withVPN, existing); err != nil {
		t.Fatalf("changing the server against itself: %v", err)
	}
	for _, tc := range []struct {
		s    unifi.L2TPServerSpec
		want string
	}{
		{unifi.L2TPServerSpec{Subnet: "192.168.3.1/24", PreSharedKey: key}, "needs a name"},
		{unifi.L2TPServerSpec{Name: "iot", Subnet: "192.168.3.1/24", PreSharedKey: key}, `named "IoT" already exists`},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "192.168.3.0/24", PreSharedKey: key}, "is a network address; give the router's address on it, e.g. 192.168.3.1/24"},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "192.168.3.1", PreSharedKey: key}, "must be the router's address with a prefix"},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "10.0.0.1/8", PreSharedKey: key}, "from /16 to /30"},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "8.8.8.1/24", PreSharedKey: key}, "private range"},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "192.168.20.129/25", PreSharedKey: key}, `overlaps network "IoT"`},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "192.168.3.1/24", PreSharedKey: key, Interface: "eth4"}, "must be an internet connection"},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "192.168.3.1/24", PreSharedKey: "short"}, "at least 16 characters"},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "192.168.3.1/24", PreSharedKey: "has a space in it 123"}, "without spaces"},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "192.168.3.1/24", PreSharedKey: key, DNS: []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}}, "at most two"},
		{unifi.L2TPServerSpec{Name: "x", Subnet: "192.168.3.1/24", PreSharedKey: key, DNS: []string{"dns.google"}}, "DNS server"},
	} {
		sp := tc.s
		if err := L2TPServer(&sp, "", nets, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("L2TPServer(%+v) = %v, want %q", tc.s, err, tc.want)
		}
	}
	second := unifi.L2TPServerSpec{Name: "Another", Subnet: "192.168.4.1/24", PreSharedKey: key}
	if err := L2TPServer(&second, "", withVPN, existing); err == nil || !strings.Contains(err.Error(), "allows only one") {
		t.Fatalf("second L2TP server: %v", err)
	}
}

func TestRADIUSUser(t *testing.T) {
	others := []unifi.RADIUSUser{{ID: "a", Name: "steve", Password: "whatever1"}}
	u := unifi.NewL2TPUser(" anne ", "password123")
	if err := RADIUSUser(&u, others); err != nil || u.Name != "anne" {
		t.Fatalf("RADIUSUser: %+v %v", u, err)
	}
	same := unifi.RADIUSUser{ID: "a", Name: "Steve", Password: "newpassword"}
	if err := RADIUSUser(&same, others); err != nil {
		t.Fatalf("changing a user against itself: %v", err)
	}
	for _, tc := range []struct {
		u    unifi.RADIUSUser
		want string
	}{
		{unifi.NewL2TPUser("", "password123"), "needs a name"},
		{unifi.NewL2TPUser("a b", "password123"), "can't contain spaces"},
		{unifi.NewL2TPUser("x", "short"), "at least 8 characters"},
		{unifi.NewL2TPUser("x", "pässwörd123"), "printable ASCII"},
		{unifi.NewL2TPUser("STEVE", "password123"), `named "steve" already exists`},
	} {
		uu := tc.u
		if err := RADIUSUser(&uu, others); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("RADIUSUser(%+v) = %v, want %q", tc.u, err, tc.want)
		}
	}
}

// An address in a VPN server's subnet isn't a place for a reservation.
func TestNetworkForSkipsVPN(t *testing.T) {
	nets := []unifi.Network{
		{ID: "lan", Name: "Default", Purpose: "corporate", Subnet: "192.168.1.1/24"},
		{ID: "vpn", Name: "L2TP", Purpose: "remote-user-vpn", Subnet: "192.168.3.1/24"},
	}
	if _, err := NetworkFor(nets, netip.MustParseAddr("192.168.3.10"), ""); err == nil {
		t.Fatal("a VPN client address was accepted for a reservation")
	}
	if _, err := NetworkFor(nets, netip.MustParseAddr("192.168.3.10"), "L2TP"); err == nil {
		t.Fatal("the VPN network was accepted by name")
	}
	if n, err := NetworkFor(nets, netip.MustParseAddr("192.168.1.10"), ""); err != nil || n.ID != "lan" {
		t.Fatalf("LAN address: %v %v", n, err)
	}
}

func TestRADIUSSecret(t *testing.T) {
	if err := RADIUSSecret("abc123"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.Repeat("x", 49), "has space", "tab\tx"} {
		if RADIUSSecret(bad) == nil {
			t.Errorf("RADIUSSecret(%q) accepted", bad)
		}
	}
}
