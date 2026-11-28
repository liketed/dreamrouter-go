package unifi

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
)

// WireGuard keys are 32 bytes, written in base64.

// NewWireGuardKeyPair makes an X25519 key pair, as wg genkey and wg pubkey do.
func NewWireGuardKeyPair() (private, public string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// WireGuardPublicKey returns the public key of a private key.
func WireGuardPublicKey(private string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(private)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("a WireGuard private key is 32 bytes in base64")
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// NewWireGuardPresharedKey makes a random preshared key (wg genpsk), an
// optional extra secret per user.
func NewWireGuardPresharedKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// WireGuardServerSpec describes a new WireGuard VPN server.
type WireGuardServerSpec struct {
	Name      string
	Enabled   bool
	Subnet    string   // the router's address on the clients' network, with the prefix, e.g. "192.168.4.1/24"
	Port      int      // UDP port clients connect to, e.g. 51820 (SuggestWireGuardPort)
	Interface string   // internet connection: "wan" (default), "wan2", …
	DNS       []string // up to two DNS servers for clients; none means the router
	// PrivateKey is the server's key; empty makes a new one.
	PrivateKey string
}

// SuggestWireGuardPort returns the router's suggestion for a free WireGuard
// port.
func (c *Client) SuggestWireGuardPort(ctx context.Context) (int, error) {
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodGet, c.v2("/network/port-suggest?service=wireguard&protocol=udp"), nil, &raw); err != nil {
		return 0, err
	}
	var out struct {
		Ports []int `json:"available_ports"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Ports) == 0 {
		return 0, fmt.Errorf("the router suggested no WireGuard port")
	}
	return out.Ports[0], nil
}

// CreateWireGuardServer creates a WireGuard server listening on the
// connection's address, whatever it is (binding "interface", as the settings
// page does). Check it with check.WireGuardServer first. Enabled, it opens
// the UDP port on the internet connection.
func (c *Client) CreateWireGuardServer(ctx context.Context, spec WireGuardServerSpec) (VPNServer, error) {
	start, stop, err := VPNClientRange(spec.Subnet)
	if err != nil {
		return VPNServer{}, err
	}
	if spec.Interface == "" {
		spec.Interface = "wan"
	}
	public := ""
	if spec.PrivateKey == "" {
		if spec.PrivateKey, public, err = NewWireGuardKeyPair(); err != nil {
			return VPNServer{}, err
		}
	} else if public, err = WireGuardPublicKey(spec.PrivateKey); err != nil {
		return VPNServer{}, err
	}
	fields := map[string]any{"name": spec.Name, "enabled": spec.Enabled, "purpose": PurposeRemoteUserVPN, "vpn_type": VPNTypeWireGuard,
		"ip_subnet": spec.Subnet, "dhcpd_start": start, "dhcpd_stop": stop, "local_port": spec.Port,
		"x_wireguard_private_key": spec.PrivateKey, "wireguard_public_key": public,
		"wireguard_interface": spec.Interface, "wireguard_local_wan_ip": "any",
		"wireguard_interface_binding_mode_ip_version": "v4", "vpn_binding_mode": "interface"}
	for k, v := range VPNDNSFields(spec.DNS) {
		fields[k] = v
	}
	return c.writeVPNServer(ctx, http.MethodPost, "/rest/networkconf", fields)
}

// WireGuardUser is a client (peer) of a WireGuard server: its address in the
// server's subnet and its public key. The router needs no private key: the
// client keeps it (NewWireGuardKeyPair makes one, and wgconfig writes the
// client's configuration with it).
type WireGuardUser struct {
	ID           string   `json:"_id,omitempty"`
	Name         string   `json:"name"`
	InterfaceIP  string   `json:"interface_ip"`
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key,omitempty"`
	AllowedIPs   []string `json:"allowed_ips,omitempty"` // networks behind the client (site-to-site); usually none
	NetworkID    string   `json:"network_id,omitempty"`
}

// ListWireGuardUsers returns the users of the WireGuard server serverID.
func (c *Client) ListWireGuardUsers(ctx context.Context, serverID string) ([]WireGuardUser, error) {
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodGet, c.v2("/wireguard/"+serverID+"/users?networkId="+serverID), nil, &raw); err != nil {
		return nil, err
	}
	var out []WireGuardUser
	if err := decodeV2List(raw, &out); err != nil {
		return nil, fmt.Errorf("GET wireguard users: unexpected response: %w", err)
	}
	if out == nil {
		out = []WireGuardUser{}
	}
	return out, nil
}

// CreateWireGuardUsers adds users (without IDs) to a server and returns
// them as stored.
func (c *Client) CreateWireGuardUsers(ctx context.Context, serverID string, users []WireGuardUser) ([]WireGuardUser, error) {
	if err := c.write(ctx, http.MethodPost, c.v2("/wireguard/"+serverID+"/users/batch"), users, nil); err != nil {
		return nil, err
	}
	return c.findWireGuardUsers(ctx, serverID, users)
}

// UpdateWireGuardUsers replaces users (with IDs), e.g. with a new public key.
func (c *Client) UpdateWireGuardUsers(ctx context.Context, serverID string, users []WireGuardUser) ([]WireGuardUser, error) {
	if err := c.write(ctx, http.MethodPut, c.v2("/wireguard/"+serverID+"/users/batch"), users, nil); err != nil {
		return nil, err
	}
	return c.findWireGuardUsers(ctx, serverID, users)
}

// DeleteWireGuardUsers deletes users of a server by ID.
func (c *Client) DeleteWireGuardUsers(ctx context.Context, serverID string, ids []string) error {
	return c.write(ctx, http.MethodPost, c.v2("/wireguard/"+serverID+"/users/batch_delete"), ids, nil)
}

func (c *Client) findWireGuardUsers(ctx context.Context, serverID string, want []WireGuardUser) ([]WireGuardUser, error) {
	all, err := c.ListWireGuardUsers(ctx, serverID)
	if err != nil {
		return nil, err
	}
	var out []WireGuardUser
	for _, w := range want {
		found := false
		for _, u := range all {
			if (w.ID != "" && u.ID == w.ID) || (w.ID == "" && u.PublicKey == w.PublicKey) {
				out = append(out, u)
				found = true
				break
			}
		}
		if !found {
			return out, fmt.Errorf("WireGuard user %q not found after saving", w.Name)
		}
	}
	return out, nil
}
