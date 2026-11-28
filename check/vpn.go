package check

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"

	"github.com/liketed/dreamrouter-go/unifi"
)

var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// routerTCPPorts are TCP ports the router's own services listen on, on every
// interface (nginx serves the web UI on 443 at 0.0.0.0).
var routerTCPPorts = map[int]string{22: "SSH", 80: "the web UI", 443: "the web UI", 8443: "the Network application"}

// MinPreSharedKey is the shortest IPsec pre-shared key L2TPServer accepts.
// Every user shares the key, and a captured handshake can be attacked
// offline, so it should be long and random.
const MinPreSharedKey = 16

// L2TPServer checks a new or changed L2TP server against the router's
// networks (including its VPN servers): a name no other network has, a
// subnet written as the router's address with a prefix (e.g.
// 192.168.3.1/24) in a private range, /16 to /30, overlapping no other
// network, an internet connection (wan, wan2, … wan11), a pre-shared key of
// at least MinPreSharedKey printable characters without spaces, at most two
// DNS servers that are IPv4 addresses, and only one L2TP server. id is the
// server being changed, or "" for a new one. It trims the fields and fills in
// Interface "wan".
func L2TPServer(s *unifi.L2TPServerSpec, id string, networks []unifi.Network, servers []unifi.VPNServer) error {
	s.Name = strings.TrimSpace(s.Name)
	s.Subnet = strings.TrimSpace(s.Subnet)
	s.Interface = strings.ToLower(strings.TrimSpace(s.Interface))
	if s.Interface == "" {
		s.Interface = "wan"
	}
	if s.Name == "" {
		return fmt.Errorf("a VPN server needs a name")
	}
	for _, n := range networks {
		if n.ID != id && strings.EqualFold(n.Name, s.Name) {
			return fmt.Errorf("a network named %q already exists", n.Name)
		}
	}
	for _, o := range servers {
		if o.ID != id && o.VPNType == unifi.VPNTypeL2TP {
			return fmt.Errorf("the router has an L2TP server already (%q); it allows only one", o.Name)
		}
	}
	subnet, err := vpnSubnet(s.Subnet, id, networks)
	if err != nil {
		return err
	}
	s.Subnet = subnet
	if !wanInterface.MatchString(s.Interface) {
		return fmt.Errorf("interface %q must be an internet connection: wan, wan2, … wan11", s.Interface)
	}
	if len(s.PreSharedKey) < MinPreSharedKey {
		return fmt.Errorf("the pre-shared key must have at least %d characters (it is shared by every user and can be attacked offline)", MinPreSharedKey)
	}
	if strings.ContainsFunc(s.PreSharedKey, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return fmt.Errorf("the pre-shared key must be printable ASCII without spaces; some clients can't type anything else")
	}
	return vpnDNS(s.DNS)
}

// RADIUSUser checks a new or changed RADIUS user: a name of printable
// characters without spaces that no other user has (case-insensitive), and a
// password of at least 8 printable ASCII characters.
func RADIUSUser(u *unifi.RADIUSUser, others []unifi.RADIUSUser) error {
	u.Name = strings.TrimSpace(u.Name)
	if u.Name == "" {
		return fmt.Errorf("a user needs a name")
	}
	if strings.ContainsFunc(u.Name, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return fmt.Errorf("user name %q can't contain spaces or control characters", u.Name)
	}
	if len(u.Password) < 8 {
		return fmt.Errorf("the password must have at least 8 characters")
	}
	if strings.ContainsFunc(u.Password, func(r rune) bool { return r < ' ' || r > '~' }) {
		return fmt.Errorf("the password must be printable ASCII; some clients can't type anything else")
	}
	for _, o := range others {
		if o.ID != "" && o.ID == u.ID {
			continue
		}
		if strings.EqualFold(o.Name, u.Name) {
			return fmt.Errorf("a user named %q already exists", o.Name)
		}
	}
	return nil
}

// RADIUSSecret checks a shared secret for the router's RADIUS server: 1 to
// 48 printable ASCII characters without spaces, as the settings page allows.
func RADIUSSecret(secret string) error {
	if secret == "" || len(secret) > 48 {
		return fmt.Errorf("the RADIUS shared secret must have 1 to 48 characters")
	}
	if strings.ContainsFunc(secret, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return fmt.Errorf("the RADIUS shared secret must be printable ASCII without spaces")
	}
	return nil
}

// vpnSubnet checks a VPN server's subnet: the router's address with a
// prefix, in a private range, /16 to /30, overlapping no network but the
// server id itself. It returns the subnet as the router stores it.
func vpnSubnet(subnet, id string, networks []unifi.Network) (string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(subnet))
	if err != nil || !p.Addr().Is4() {
		return "", fmt.Errorf("subnet %q must be the router's address with a prefix, e.g. 192.168.3.1/24", subnet)
	}
	if p.Bits() < 16 || p.Bits() > 30 {
		return "", fmt.Errorf("subnet %s must be from /16 to /30", p)
	}
	if p.Addr() == p.Masked().Addr() {
		return "", fmt.Errorf("subnet %s is a network address; give the router's address on it, e.g. %s/%d", p, p.Masked().Addr().Next(), p.Bits())
	}
	private := false
	for _, r := range privateRanges {
		if r.Contains(p.Masked().Addr()) && r.Bits() <= p.Bits() {
			private = true
		}
	}
	if !private {
		return "", fmt.Errorf("subnet %s must be in a private range (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16)", p)
	}
	if _, _, err := unifi.VPNClientRange(p.String()); err != nil {
		return "", err
	}
	for _, n := range networks {
		if n.ID == id {
			continue
		}
		if np, err := netip.ParsePrefix(n.Subnet); err == nil && np.Masked().Overlaps(p.Masked()) {
			return "", fmt.Errorf("subnet %s overlaps network %q (%s)", p.Masked(), n.Name, np.Masked())
		}
	}
	return p.String(), nil
}

func vpnDNS(dns []string) error {
	if len(dns) > 2 {
		return fmt.Errorf("a VPN server hands out at most two DNS servers")
	}
	for i, d := range dns {
		a, err := IPv4(d)
		if err != nil {
			return fmt.Errorf("DNS server: %w", err)
		}
		dns[i] = a.String()
	}
	return nil
}

// WireGuardServer checks a new or changed WireGuard server against the
// router's networks and VPN servers: a name no other network has, a subnet
// as for L2TPServer, a UDP port from 1 to 65535 no other VPN server uses, an
// internet connection (wan, wan2, … wan11), a private key if one is given,
// and at most two IPv4 DNS servers. It trims the fields and fills in
// Interface "wan".
func WireGuardServer(s *unifi.WireGuardServerSpec, id string, networks []unifi.Network, servers []unifi.VPNServer) error {
	s.Name = strings.TrimSpace(s.Name)
	s.Interface = strings.ToLower(strings.TrimSpace(s.Interface))
	if s.Interface == "" {
		s.Interface = "wan"
	}
	if s.Name == "" || len(s.Name) > 32 {
		return fmt.Errorf("a VPN server needs a name of 1 to 32 characters")
	}
	for _, n := range networks {
		if n.ID != id && strings.EqualFold(n.Name, s.Name) {
			return fmt.Errorf("a network named %q already exists", n.Name)
		}
	}
	subnet, err := vpnSubnet(s.Subnet, id, networks)
	if err != nil {
		return err
	}
	s.Subnet = subnet
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("port %d must be from 1 to 65535 (WireGuard usually uses 51820)", s.Port)
	}
	for _, o := range servers {
		if o.ID != id && o.VPNType == unifi.VPNTypeWireGuard && o.LocalPort == s.Port && o.WireGuardInterface == s.Interface {
			return fmt.Errorf("the WireGuard server %q already uses port %d on %s", o.Name, s.Port, s.Interface)
		}
	}
	if !wanInterface.MatchString(s.Interface) {
		return fmt.Errorf("interface %q must be an internet connection: wan, wan2, … wan11", s.Interface)
	}
	if s.PrivateKey != "" {
		if err := wireGuardKey(s.PrivateKey); err != nil {
			return fmt.Errorf("private key: %w", err)
		}
	}
	return vpnDNS(s.DNS)
}

func wireGuardKey(k string) error {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
	if err != nil || len(b) != 32 {
		return fmt.Errorf("a WireGuard key is 32 bytes in base64 (44 characters, as wg genkey makes)")
	}
	return nil
}

// WireGuardUser checks a new or changed user of the WireGuard server srv: a
// name of 1 to 32 characters, an address inside the server's subnet that
// isn't the router's, the network or broadcast address, or another user's, a
// valid public key no other user has, and a valid preshared key if set.
func WireGuardUser(u *unifi.WireGuardUser, srv unifi.VPNServer, others []unifi.WireGuardUser) error {
	u.Name = strings.TrimSpace(u.Name)
	u.InterfaceIP = strings.TrimSpace(u.InterfaceIP)
	u.PublicKey = strings.TrimSpace(u.PublicKey)
	if u.Name == "" || len(u.Name) > 32 {
		return fmt.Errorf("a WireGuard user needs a name of 1 to 32 characters")
	}
	p, err := netip.ParsePrefix(srv.Subnet)
	if err != nil {
		return fmt.Errorf("the server's subnet %q is not valid", srv.Subnet)
	}
	a, err := IPv4(u.InterfaceIP)
	if err != nil {
		return fmt.Errorf("address: %w", err)
	}
	u.InterfaceIP = a.String()
	if !p.Masked().Contains(a) {
		return fmt.Errorf("address %s must be in the server's subnet %s", a, p.Masked())
	}
	start, stop, _ := unifi.VPNClientRange(p.String())
	first, last := netip.MustParseAddr(start), netip.MustParseAddr(stop)
	switch {
	case a == p.Addr():
		return fmt.Errorf("address %s is the router's own", a)
	case a.Less(first) || last.Less(a):
		return fmt.Errorf("address %s is the subnet's network or broadcast address; use %s to %s", a, first, last)
	}
	if err := wireGuardKey(u.PublicKey); err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	if u.PublicKey == srv.WireGuardPublicKey {
		return fmt.Errorf("the public key is the server's; give the client's own")
	}
	if u.PresharedKey != "" {
		if err := wireGuardKey(u.PresharedKey); err != nil {
			return fmt.Errorf("preshared key: %w", err)
		}
	}
	for _, o := range others {
		if o.ID != "" && o.ID == u.ID {
			continue
		}
		switch {
		case strings.EqualFold(o.Name, u.Name):
			return fmt.Errorf("a WireGuard user named %q already exists", o.Name)
		case o.InterfaceIP == u.InterfaceIP:
			return fmt.Errorf("%s is already the address of %q", u.InterfaceIP, o.Name)
		case o.PublicKey == u.PublicKey:
			return fmt.Errorf("the public key is already %q's", o.Name)
		}
	}
	return nil
}

// FreeWireGuardAddress returns the first address in the server's client
// range that no user has.
func FreeWireGuardAddress(srv unifi.VPNServer, users []unifi.WireGuardUser) (string, error) {
	start, stop, err := unifi.VPNClientRange(srv.Subnet)
	if err != nil {
		return "", err
	}
	used := map[string]bool{}
	for _, u := range users {
		used[u.InterfaceIP] = true
	}
	last := netip.MustParseAddr(stop)
	for a := netip.MustParseAddr(start); !last.Less(a); a = a.Next() {
		if !used[a.String()] {
			return a.String(), nil
		}
	}
	return "", fmt.Errorf("the WireGuard server %q has no free addresses left", srv.Name)
}

// OpenVPNServer checks a new or changed OpenVPN server against the router's
// networks and VPN servers: a name no other network has, a subnet as for
// L2TPServer, a port from 1 to 65535 and protocol ("UDP" or "TCP", in any case) no other
// VPN server on the connection uses (WireGuard servers use UDP), an internet
// connection, at most two IPv4 DNS servers, and only one OpenVPN server. It
// trims the fields, writes the protocol as the router wants it, and fills in
// Interface "wan" and Protocol "UDP".
func OpenVPNServer(s *unifi.OpenVPNServerSpec, id string, networks []unifi.Network, servers []unifi.VPNServer) error {
	s.Name = strings.TrimSpace(s.Name)
	s.Interface = strings.ToLower(strings.TrimSpace(s.Interface))
	s.Protocol = strings.ToUpper(strings.TrimSpace(s.Protocol))
	if s.Interface == "" {
		s.Interface = "wan"
	}
	if s.Protocol == "" {
		s.Protocol = unifi.OpenVPNUDP
	}
	if s.Name == "" || len(s.Name) > 32 {
		return fmt.Errorf("a VPN server needs a name of 1 to 32 characters")
	}
	for _, n := range networks {
		if n.ID != id && strings.EqualFold(n.Name, s.Name) {
			return fmt.Errorf("a network named %q already exists", n.Name)
		}
	}
	for _, o := range servers {
		if o.ID != id && o.VPNType == unifi.VPNTypeOpenVPN {
			return fmt.Errorf("the router has an OpenVPN server already (%q); it allows only one", o.Name)
		}
	}
	subnet, err := vpnSubnet(s.Subnet, id, networks)
	if err != nil {
		return err
	}
	s.Subnet = subnet
	if s.Protocol != unifi.OpenVPNUDP && s.Protocol != unifi.OpenVPNTCP {
		return fmt.Errorf("protocol %q must be UDP or TCP", s.Protocol)
	}
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("port %d must be from 1 to 65535 (OpenVPN usually uses 1194)", s.Port)
	}
	if why, ok := routerTCPPorts[s.Port]; ok && s.Protocol == unifi.OpenVPNTCP {
		return fmt.Errorf("TCP port %d is the router's own (%s): an OpenVPN server can't listen on it, and the firewall would let the internet reach the router's service instead; use another, e.g. 1194", s.Port, why)
	}
	if !wanInterface.MatchString(s.Interface) {
		return fmt.Errorf("interface %q must be an internet connection: wan, wan2, … wan11", s.Interface)
	}
	for _, o := range servers {
		if o.ID == id || o.Interface() != s.Interface || o.LocalPort != s.Port {
			continue
		}
		proto := o.Protocol
		if o.VPNType == unifi.VPNTypeWireGuard {
			proto = unifi.OpenVPNUDP
		}
		if proto == s.Protocol {
			return fmt.Errorf("the VPN server %q already uses %s port %d on %s", o.Name, s.Protocol, s.Port, s.Interface)
		}
	}
	return vpnDNS(s.DNS)
}
