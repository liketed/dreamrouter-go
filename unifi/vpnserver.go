package unifi

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
)

// VPN server types (vpn_type of a remote-user-vpn network).
const (
	VPNTypeL2TP      = "l2tp-server"
	VPNTypeWireGuard = "wireguard-server"
	VPNTypeOpenVPN   = "openvpn-server"
)

// PurposeRemoteUserVPN is the network purpose of VPN servers.
const PurposeRemoteUserVPN = "remote-user-vpn"

// VPNServer is a VPN server for remote users (Settings → VPN → VPN
// Server): L2TP, WireGuard or OpenVPN (VPNType). The router stores it as a network with purpose remote-user-vpn:
// Subnet is the router's address on the network VPN clients join, and
// clients get addresses from DHCPStart to DHCPStop.
//
// L2TP over IPsec authenticates the tunnel with PreSharedKey (shared by all
// users) and users with RADIUS: RADIUSProfileID is the router's own profile
// (DefaultRADIUSProfile) for its local users (ListRADIUSUsers), or an
// external one. L2TPLocalWANIP "any" listens on the connection's current
// address, whatever it is.
type VPNServer struct {
	ID         string `json:"_id,omitempty"`
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	Purpose    string `json:"purpose"`
	VPNType    string `json:"vpn_type"`
	Subnet     string `json:"ip_subnet"`
	DHCPStart  string `json:"dhcpd_start"`
	DHCPStop   string `json:"dhcpd_stop"`
	DNSEnabled bool   `json:"dhcpd_dns_enabled"`
	DNS1       string `json:"dhcpd_dns_1"`
	DNS2       string `json:"dhcpd_dns_2"`

	// WireGuard.
	LocalPort           int    `json:"local_port"`              // UDP port clients connect to
	WireGuardInterface  string `json:"wireguard_interface"`     // "wan", "wan2", …
	WireGuardLocalWANIP string `json:"wireguard_local_wan_ip"`  // "any", or one of the connection's addresses
	WireGuardPrivateKey string `json:"x_wireguard_private_key"` // the server's
	WireGuardPublicKey  string `json:"wireguard_public_key"`    // the server's, which clients need
	BindingMode         string `json:"vpn_binding_mode"`        // "interface", "static" or "any"

	// OpenVPN (and LocalPort).
	OpenVPNInterface    string `json:"openvpn_interface"`
	OpenVPNLocalWANIP   string `json:"openvpn_local_wan_ip"`
	Protocol            string `json:"vpn_protocol"` // "UDP" or "TCP"
	CompressionDisabled bool   `json:"openvpn_compression_disabled"`

	// L2TP.
	L2TPInterface    string `json:"l2tp_interface"`    // "wan", "wan2", …
	L2TPLocalWANIP   string `json:"l2tp_local_wan_ip"` // "any", or one of the connection's addresses
	PreSharedKey     string `json:"x_ipsec_pre_shared_key"`
	RADIUSProfileID  string `json:"radiusprofile_id"`
	AllowWeakCiphers bool   `json:"l2tp_allow_weak_ciphers"` // for old clients
	RequireMSCHAPv2  bool   `json:"require_mschapv2"`
}

// Interface is the internet connection the server listens on.
func (s VPNServer) Interface() string {
	switch s.VPNType {
	case VPNTypeWireGuard:
		return s.WireGuardInterface
	case VPNTypeOpenVPN:
		return s.OpenVPNInterface
	}
	return s.L2TPInterface
}

// DNS returns the DNS servers handed to clients; none means the router.
func (s VPNServer) DNS() []string {
	var out []string
	if s.DNSEnabled {
		for _, d := range []string{s.DNS1, s.DNS2} {
			if d != "" {
				out = append(out, d)
			}
		}
	}
	return out
}

// L2TPServerSpec describes a new L2TP over IPsec server.
type L2TPServerSpec struct {
	Name             string
	Enabled          bool
	Subnet           string   // the router's address on the clients' network, with the prefix, e.g. "192.168.3.1/24"
	PreSharedKey     string   // IPsec pre-shared key, shared by every user
	Interface        string   // internet connection: "wan" (default), "wan2", …
	DNS              []string // up to two DNS servers for clients; none means the router
	RADIUSProfileID  string   // default: the router's own profile, for local users
	AllowWeakCiphers bool
	RequireMSCHAPv2  bool
}

// VPNClientRange is the address range a VPN server hands out on subnet (the
// router's address with the prefix): every address after the router's, up to
// the last before the broadcast address.
func VPNClientRange(subnet string) (start, stop string, err error) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil || !p.Addr().Is4() {
		return "", "", fmt.Errorf("subnet %q must be an address with a prefix, e.g. 192.168.3.1/24", subnet)
	}
	if p.Bits() > 30 {
		return "", "", fmt.Errorf("subnet %s is too small for VPN clients", subnet)
	}
	n := p.Masked().Addr().As4()
	base := uint32(n[0])<<24 | uint32(n[1])<<16 | uint32(n[2])<<8 | uint32(n[3])
	size := uint32(1) << (32 - p.Bits())
	gw := p.Addr().As4()
	g := uint32(gw[0])<<24 | uint32(gw[1])<<16 | uint32(gw[2])<<8 | uint32(gw[3])
	first, last := g+1, base+size-2
	if g == base+size-2 { // the router has the last address: hand out the ones before it
		first, last = base+1, g-1
	}
	if first > last {
		return "", "", fmt.Errorf("subnet %s leaves no addresses for VPN clients", subnet)
	}
	addr := func(v uint32) string {
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()
	}
	return addr(first), addr(last), nil
}

// ListVPNServers returns the VPN servers for remote users.
func (c *Client) ListVPNServers(ctx context.Context) ([]VPNServer, error) {
	var env classicEnvelope
	if err := c.do(ctx, http.MethodGet, c.classic("/rest/networkconf"), nil, &env); err != nil {
		return nil, err
	}
	var all []VPNServer
	if err := decodeClassic(http.MethodGet, "/rest/networkconf", env, &all); err != nil {
		return nil, err
	}
	out := []VPNServer{}
	for _, s := range all {
		if s.Purpose == PurposeRemoteUserVPN {
			out = append(out, s)
		}
	}
	return out, nil
}

// CreateL2TPServer creates an L2TP over IPsec server listening on any of the
// connection's addresses. Check it with check.L2TPServer first. Enabled, it
// opens UDP 500, 4500 and 1701 on the internet connection.
func (c *Client) CreateL2TPServer(ctx context.Context, spec L2TPServerSpec) (VPNServer, error) {
	start, stop, err := VPNClientRange(spec.Subnet)
	if err != nil {
		return VPNServer{}, err
	}
	if spec.Interface == "" {
		spec.Interface = "wan"
	}
	if spec.RADIUSProfileID == "" {
		p, err := c.DefaultRADIUSProfile(ctx)
		if err != nil {
			return VPNServer{}, err
		}
		spec.RADIUSProfileID = p.ID
	}
	fields := map[string]any{"name": spec.Name, "enabled": spec.Enabled, "purpose": PurposeRemoteUserVPN, "vpn_type": VPNTypeL2TP,
		"ip_subnet": spec.Subnet, "dhcpd_start": start, "dhcpd_stop": stop,
		"l2tp_interface": spec.Interface, "l2tp_local_wan_ip": "any", "x_ipsec_pre_shared_key": spec.PreSharedKey,
		"radiusprofile_id": spec.RADIUSProfileID, "l2tp_allow_weak_ciphers": spec.AllowWeakCiphers, "require_mschapv2": spec.RequireMSCHAPv2}
	for k, v := range VPNDNSFields(spec.DNS) {
		fields[k] = v
	}
	return c.writeVPNServer(ctx, http.MethodPost, "/rest/networkconf", fields)
}

// VPNDNSFields returns the API fields that hand VPN clients these DNS
// servers (at most two); none means the router itself.
func VPNDNSFields(servers []string) map[string]any {
	f := map[string]any{"dhcpd_dns_enabled": len(servers) > 0, "dhcpd_dns_1": "", "dhcpd_dns_2": ""}
	for i, s := range servers {
		if i < 2 {
			f[fmt.Sprintf("dhcpd_dns_%d", i+1)] = s
		}
	}
	return f
}

// UpdateVPNServer changes fields of a VPN server (API names, e.g.
// {"enabled": false} or {"x_ipsec_pre_shared_key": key}).
func (c *Client) UpdateVPNServer(ctx context.Context, id string, fields map[string]any) (VPNServer, error) {
	return c.writeVPNServer(ctx, http.MethodPut, "/rest/networkconf/"+id, fields)
}

// DeleteVPNServer deletes a VPN server. Its users (RADIUS users) are kept.
func (c *Client) DeleteVPNServer(ctx context.Context, id string) error {
	return c.DeleteNetwork(ctx, id)
}

func (c *Client) writeVPNServer(ctx context.Context, method, path string, fields map[string]any) (VPNServer, error) {
	var env classicEnvelope
	if err := c.write(ctx, method, c.classic(path), fields, &env); err != nil {
		return VPNServer{}, err
	}
	var out []VPNServer
	if err := decodeClassic(method, path, env, &out); err != nil {
		return VPNServer{}, err
	}
	if len(out) == 0 {
		return VPNServer{}, fmt.Errorf("%s %s: empty response", method, path)
	}
	return out[0], nil
}

// WANStatus is whether an internet connection (by interface name, "wan",
// "wan2", …) has an address now, what it is, and whether it carries the
// router's traffic. A VPN server on a connection without an address doesn't
// start: the router logs "AddressSelector is not ready".
type WANStatus struct {
	Interface string
	Up        bool
	IP        string
	Active    bool
}

// WANStatusOf returns the status of the internet connection iface ("wan",
// "wan2"). The router reports the first two connections.
func (c *Client) WANStatusOf(ctx context.Context, iface string) (WANStatus, error) {
	g, err := c.gateway(ctx)
	if err != nil {
		return WANStatus{}, err
	}
	var link rawWANLink
	switch iface {
	case "", "wan":
		iface, link = "wan", g.WAN1
	case "wan2":
		link = g.WAN2
	default:
		return WANStatus{Interface: iface}, fmt.Errorf("the router reports only wan and wan2, not %q", iface)
	}
	return WANStatus{Interface: iface, Up: link.Up && link.IP != "", IP: link.IP,
		Active: link.IP != "" && link.IP == g.Uplink.IP}, nil
}
