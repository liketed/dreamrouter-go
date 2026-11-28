package unifi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// OpenVPN protocols (vpn_protocol). The router accepts only these
// spellings: lower case is refused as api.err.InvalidPayload.
const (
	OpenVPNUDP = "UDP"
	OpenVPNTCP = "TCP"
)

// OpenVPNServerSpec describes a new OpenVPN server. Its users are the
// router's RADIUS users (ListRADIUSUsers; NewL2TPUser makes one), the same
// as an L2TP server's, so the RADIUS server must be enabled.
type OpenVPNServerSpec struct {
	Name      string
	Enabled   bool
	Subnet    string   // the router's address on the clients' network, with the prefix, e.g. "192.168.5.1/24"
	Port      int      // port clients connect to (SuggestOpenVPNPort), e.g. 1194, or 443 over TCP
	Protocol  string   // OpenVPNUDP (default) or OpenVPNTCP
	Interface string   // internet connection: "wan" (default), "wan2", …
	DNS       []string // up to two DNS servers for clients; none means the router
	// RADIUSProfileID defaults to the router's own profile, for local users.
	RADIUSProfileID string
}

// SuggestOpenVPNPort returns the router's suggestion for a free OpenVPN port.
func (c *Client) SuggestOpenVPNPort(ctx context.Context) (int, error) {
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodGet, c.v2("/network/port-suggest?service=openvpn"), nil, &raw); err != nil {
		return 0, err
	}
	var out struct {
		Ports []int `json:"available_ports"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Ports) == 0 {
		return 0, fmt.Errorf("the router suggested no OpenVPN port")
	}
	return out.Ports[0], nil
}

// CreateOpenVPNServer creates an OpenVPN server listening on any of the
// connection's addresses, without compression (as the settings page creates
// them: compression in VPNs is unsafe). Check it with check.OpenVPNServer
// first. Enabled, it opens the port on the internet connection.
func (c *Client) CreateOpenVPNServer(ctx context.Context, spec OpenVPNServerSpec) (VPNServer, error) {
	start, stop, err := VPNClientRange(spec.Subnet)
	if err != nil {
		return VPNServer{}, err
	}
	if spec.Interface == "" {
		spec.Interface = "wan"
	}
	if spec.Protocol == "" {
		spec.Protocol = OpenVPNUDP
	}
	if spec.RADIUSProfileID == "" {
		p, err := c.DefaultRADIUSProfile(ctx)
		if err != nil {
			return VPNServer{}, err
		}
		spec.RADIUSProfileID = p.ID
	}
	fields := map[string]any{"name": spec.Name, "enabled": spec.Enabled, "purpose": PurposeRemoteUserVPN, "vpn_type": VPNTypeOpenVPN,
		"ip_subnet": spec.Subnet, "dhcpd_start": start, "dhcpd_stop": stop, "local_port": spec.Port, "vpn_protocol": spec.Protocol,
		"openvpn_interface": spec.Interface, "openvpn_local_wan_ip": "any", "openvpn_compression_disabled": true,
		"radiusprofile_id": spec.RADIUSProfileID}
	for k, v := range VPNDNSFields(spec.DNS) {
		fields[k] = v
	}
	return c.writeVPNServer(ctx, http.MethodPost, "/rest/networkconf", fields)
}

// OpenVPNClientConfig returns the client configuration (.ovpn) the router
// makes for an OpenVPN server: its address, port, protocol, cipher and
// certificates. It holds no user's password: users sign in with their RADIUS
// user name and password. The remote address in it is the router's current
// one; set another (a dynamic DNS name) with ReplaceOpenVPNRemote.
//
// Right after a server is created the router hasn't made its certificates
// yet and returns the file with them empty; this waits (up to
// OpenVPNConfigWait) until they are there.
func (c *Client) OpenVPNClientConfig(ctx context.Context, serverID string) (string, error) {
	deadline := time.Now().Add(OpenVPNConfigWait)
	for {
		text, err := c.openVPNConfigOnce(ctx, serverID)
		if err != nil || openVPNConfigComplete(text) {
			return text, err
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("the router hasn't made the OpenVPN server's certificates yet; try again in a minute")
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(openVPNConfigPoll):
		}
	}
}

// OpenVPNConfigWait is how long OpenVPNClientConfig waits for a new
// server's certificates.
var OpenVPNConfigWait = 30 * time.Second

var openVPNConfigPoll = 2 * time.Second

// openVPNConfigComplete reports whether a client configuration has its CA
// and client certificate filled in.
func openVPNConfigComplete(text string) bool {
	block := func(tag string) string {
		i := strings.Index(text, "<"+tag+">")
		j := strings.Index(text, "</"+tag+">")
		if i < 0 || j < i {
			return ""
		}
		return text[i:j]
	}
	return strings.Contains(block("ca"), "BEGIN") && strings.Contains(block("cert"), "BEGIN") && strings.Contains(block("key"), "BEGIN")
}

func (c *Client) openVPNConfigOnce(ctx context.Context, serverID string) (string, error) {
	var body []byte
	if err := c.do(ctx, http.MethodGet, c.v2("/vpn/openvpn/"+serverID+"/configuration"), nil, &body); err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(body))
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		// In case a version wraps the file in JSON.
		var v any
		if err := json.Unmarshal(body, &v); err == nil {
			if s, ok := findConfigString(v); ok {
				text = s
			}
		}
	}
	if !strings.Contains(text, "remote ") {
		return "", fmt.Errorf("the router's OpenVPN configuration for %s is not a client configuration", serverID)
	}
	return text + "\n", nil
}

// findConfigString finds the longest string in a JSON value, the file.
func findConfigString(v any) (string, bool) {
	best := ""
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			if len(t) > len(best) {
				best = t
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return best, best != ""
}

// ReplaceOpenVPNRemote sets the address clients connect to in an OpenVPN
// client configuration, e.g. to a dynamic DNS name, keeping the port and
// protocol.
func ReplaceOpenVPNRemote(config, host string) string {
	lines := strings.Split(config, "\n")
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "remote" {
			f[1] = host
			lines[i] = strings.Join(f, " ")
		}
	}
	return strings.Join(lines, "\n")
}

// OpenVPNFullTunnel adds "redirect-gateway def1" to a client configuration,
// so all traffic, DNS included, goes through the VPN. The router's server
// pushes only a route to the LAN and its DNS server: with that alone, iOS
// and macOS keep asking their own DNS servers for every name, so names on
// the LAN (e.g. nas.home.internal) don't resolve.
func OpenVPNFullTunnel(config string) string {
	if strings.Contains(config, "redirect-gateway") {
		return config
	}
	if i := strings.Index(config, "\n<"); i >= 0 {
		return config[:i+1] + "redirect-gateway def1\n" + config[i+1:]
	}
	return strings.TrimRight(config, "\n") + "\nredirect-gateway def1\n"
}
