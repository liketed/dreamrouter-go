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

func TestWireGuardServer(t *testing.T) {
	nets := []unifi.Network{{ID: "lan", Name: "Default", Purpose: "corporate", Subnet: "192.168.1.1/24"}}
	servers := []unifi.VPNServer{{ID: "wg1", Name: "WG", VPNType: unifi.VPNTypeWireGuard, LocalPort: 51820, WireGuardInterface: "wan", Subnet: "192.168.4.1/24"}}
	s := unifi.WireGuardServerSpec{Name: " Home ", Subnet: "192.168.5.1/24", Port: 51821, Interface: "WAN2"}
	if err := WireGuardServer(&s, "", nets, servers); err != nil || s.Name != "Home" || s.Interface != "wan2" {
		t.Fatalf("WireGuardServer: %+v %v", s, err)
	}
	for _, tc := range []struct {
		s    unifi.WireGuardServerSpec
		want string
	}{
		{unifi.WireGuardServerSpec{Subnet: "192.168.5.1/24", Port: 51821}, "needs a name"},
		{unifi.WireGuardServerSpec{Name: strings.Repeat("x", 33), Subnet: "192.168.5.1/24", Port: 51821}, "1 to 32 characters"},
		{unifi.WireGuardServerSpec{Name: "x", Subnet: "192.168.5.0/24", Port: 51821}, "is a network address"},
		{unifi.WireGuardServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 0}, "from 1 to 65535"},
		{unifi.WireGuardServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 51820}, `"WG" already uses port 51820 on wan`},
		{unifi.WireGuardServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 51821, PrivateKey: "nope"}, "32 bytes in base64"},
		{unifi.WireGuardServerSpec{Name: "x", Subnet: "192.168.1.129/25", Port: 51821}, `overlaps network "Default"`},
		{unifi.WireGuardServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 51821, DNS: []string{"a", "b", "c"}}, "at most two"},
	} {
		sp := tc.s
		if err := WireGuardServer(&sp, "", nets, servers); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("WireGuardServer(%+v) = %v, want %q", tc.s, err, tc.want)
		}
	}
	// The same port on another connection is fine.
	other := unifi.WireGuardServerSpec{Name: "y", Subnet: "192.168.6.1/24", Port: 51820, Interface: "wan2"}
	if err := WireGuardServer(&other, "", nets, servers); err != nil {
		t.Fatalf("same port, other connection: %v", err)
	}
}

func TestWireGuardUser(t *testing.T) {
	_, pubA, _ := unifi.NewWireGuardKeyPair()
	_, pubB, _ := unifi.NewWireGuardKeyPair()
	_, srvPub, _ := unifi.NewWireGuardKeyPair()
	srv := unifi.VPNServer{ID: "wg", Name: "WG", Subnet: "192.168.4.1/24", WireGuardPublicKey: srvPub}
	others := []unifi.WireGuardUser{{ID: "a", Name: "anne", InterfaceIP: "192.168.4.2", PublicKey: pubA}}
	u := unifi.WireGuardUser{Name: " bob ", InterfaceIP: "192.168.4.3", PublicKey: pubB}
	if err := WireGuardUser(&u, srv, others); err != nil || u.Name != "bob" {
		t.Fatalf("WireGuardUser: %+v %v", u, err)
	}
	if ip, err := FreeWireGuardAddress(srv, others); err != nil || ip != "192.168.4.3" {
		t.Fatalf("FreeWireGuardAddress = %s %v", ip, err)
	}
	for _, tc := range []struct {
		u    unifi.WireGuardUser
		want string
	}{
		{unifi.WireGuardUser{InterfaceIP: "192.168.4.3", PublicKey: pubB}, "needs a name"},
		{unifi.WireGuardUser{Name: "x", InterfaceIP: "192.168.5.3", PublicKey: pubB}, "must be in the server's subnet 192.168.4.0/24"},
		{unifi.WireGuardUser{Name: "x", InterfaceIP: "192.168.4.1", PublicKey: pubB}, "the router's own"},
		{unifi.WireGuardUser{Name: "x", InterfaceIP: "192.168.4.255", PublicKey: pubB}, "broadcast"},
		{unifi.WireGuardUser{Name: "x", InterfaceIP: "192.168.4.2", PublicKey: pubB}, `already the address of "anne"`},
		{unifi.WireGuardUser{Name: "ANNE", InterfaceIP: "192.168.4.3", PublicKey: pubB}, `named "anne" already exists`},
		{unifi.WireGuardUser{Name: "x", InterfaceIP: "192.168.4.3", PublicKey: pubA}, `already "anne"'s`},
		{unifi.WireGuardUser{Name: "x", InterfaceIP: "192.168.4.3", PublicKey: "short"}, "public key: a WireGuard key"},
		{unifi.WireGuardUser{Name: "x", InterfaceIP: "192.168.4.3", PublicKey: srvPub}, "is the server's"},
		{unifi.WireGuardUser{Name: "x", InterfaceIP: "192.168.4.3", PublicKey: pubB, PresharedKey: "bad"}, "preshared key"},
	} {
		uu := tc.u
		if err := WireGuardUser(&uu, srv, others); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("WireGuardUser(%+v) = %v, want %q", tc.u, err, tc.want)
		}
	}
}

func TestOpenVPNServer(t *testing.T) {
	nets := []unifi.Network{{ID: "lan", Name: "Default", Purpose: "corporate", Subnet: "192.168.1.1/24"}}
	wg := unifi.VPNServer{ID: "wg", Name: "WG", VPNType: unifi.VPNTypeWireGuard, LocalPort: 51820, WireGuardInterface: "wan", Subnet: "192.168.4.1/24"}
	s := unifi.OpenVPNServerSpec{Name: " OpenVPN ", Subnet: "192.168.5.1/24", Port: 1194}
	if err := OpenVPNServer(&s, "", nets, []unifi.VPNServer{wg}); err != nil || s.Name != "OpenVPN" || s.Protocol != "UDP" || s.Interface != "wan" {
		t.Fatalf("OpenVPNServer: %+v %v", s, err)
	}
	// UDP 443 is fine (the router's web UI is TCP).
	udp443 := unifi.OpenVPNServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 443}
	if err := OpenVPNServer(&udp443, "", nets, nil); err != nil {
		t.Fatalf("udp 443: %v", err)
	}
	// TCP on WireGuard's (UDP) port is fine.
	tcp := unifi.OpenVPNServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 51820, Protocol: "TCP"}
	if err := OpenVPNServer(&tcp, "", nets, []unifi.VPNServer{wg}); err != nil || tcp.Protocol != "TCP" {
		t.Fatalf("tcp on a udp port: %v", err)
	}
	ovpn := unifi.VPNServer{ID: "o", Name: "Old", VPNType: unifi.VPNTypeOpenVPN, LocalPort: 1194, Protocol: "UDP", OpenVPNInterface: "wan"}
	for _, tc := range []struct {
		s       unifi.OpenVPNServerSpec
		servers []unifi.VPNServer
		want    string
	}{
		{unifi.OpenVPNServerSpec{Subnet: "192.168.5.1/24", Port: 1194}, nil, "needs a name"},
		{unifi.OpenVPNServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 1194, Protocol: "sctp"}, nil, "must be UDP or TCP"},
		{unifi.OpenVPNServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 70000}, nil, "from 1 to 65535"},
		{unifi.OpenVPNServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 443, Protocol: "tcp"}, nil, "TCP port 443 is the router's own (the web UI)"},
		{unifi.OpenVPNServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 51820}, []unifi.VPNServer{wg}, `"WG" already uses UDP port 51820 on wan`},
		{unifi.OpenVPNServerSpec{Name: "x", Subnet: "192.168.6.1/24", Port: 1195}, []unifi.VPNServer{ovpn}, "allows only one"},
		{unifi.OpenVPNServerSpec{Name: "x", Subnet: "192.168.5.0/24", Port: 1194}, nil, "is a network address"},
		{unifi.OpenVPNServerSpec{Name: "x", Subnet: "192.168.5.1/24", Port: 1194, Interface: "eth4"}, nil, "must be an internet connection"},
	} {
		sp := tc.s
		if err := OpenVPNServer(&sp, "", nets, tc.servers); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("OpenVPNServer(%+v) = %v, want %q", tc.s, err, tc.want)
		}
	}
}
