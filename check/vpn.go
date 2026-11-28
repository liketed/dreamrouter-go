package check

import (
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
	p, err := netip.ParsePrefix(s.Subnet)
	if err != nil || !p.Addr().Is4() {
		return fmt.Errorf("subnet %q must be the router's address with a prefix, e.g. 192.168.3.1/24", s.Subnet)
	}
	if p.Bits() < 16 || p.Bits() > 30 {
		return fmt.Errorf("subnet %s must be from /16 to /30", p)
	}
	if p.Addr() == p.Masked().Addr() {
		return fmt.Errorf("subnet %s is a network address; give the router's address on it, e.g. %s/%d", p, p.Masked().Addr().Next(), p.Bits())
	}
	private := false
	for _, r := range privateRanges {
		if r.Contains(p.Masked().Addr()) && r.Bits() <= p.Bits() {
			private = true
		}
	}
	if !private {
		return fmt.Errorf("subnet %s must be in a private range (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16)", p)
	}
	if _, _, err := unifi.VPNClientRange(p.String()); err != nil {
		return err
	}
	for _, n := range networks {
		if n.ID == id {
			continue
		}
		if np, err := netip.ParsePrefix(n.Subnet); err == nil && np.Masked().Overlaps(p.Masked()) {
			return fmt.Errorf("subnet %s overlaps network %q (%s)", p.Masked(), n.Name, np.Masked())
		}
	}
	s.Subnet = p.String()
	if !wanInterface.MatchString(s.Interface) {
		return fmt.Errorf("interface %q must be an internet connection: wan, wan2, … wan11", s.Interface)
	}
	if len(s.PreSharedKey) < MinPreSharedKey {
		return fmt.Errorf("the pre-shared key must have at least %d characters (it is shared by every user and can be attacked offline)", MinPreSharedKey)
	}
	if strings.ContainsFunc(s.PreSharedKey, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return fmt.Errorf("the pre-shared key must be printable ASCII without spaces; some clients can't type anything else")
	}
	if len(s.DNS) > 2 {
		return fmt.Errorf("a VPN server hands out at most two DNS servers")
	}
	for i, d := range s.DNS {
		a, err := IPv4(d)
		if err != nil {
			return fmt.Errorf("DNS server: %w", err)
		}
		s.DNS[i] = a.String()
	}
	return nil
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
