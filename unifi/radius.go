package unifi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// RADIUS tunnel attributes of a user (RFC 2868): an L2TP user has tunnel
// type 3 over IPv4 (medium type 1).
const (
	TunnelTypeL2TP   = 3
	TunnelMediumIPv4 = 1
)

// RADIUSProfile is a RADIUS profile (Settings → Profiles → RADIUS). The
// router's own one (NoDelete, named "Default") serves its local users.
type RADIUSProfile struct {
	ID       string `json:"_id"`
	Name     string `json:"name"`
	NoDelete bool   `json:"attr_no_delete"`
}

// ListRADIUSProfiles returns the RADIUS profiles.
func (c *Client) ListRADIUSProfiles(ctx context.Context) ([]RADIUSProfile, error) {
	var out []RADIUSProfile
	if err := c.classicGet(ctx, "/rest/radiusprofile", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DefaultRADIUSProfile returns the router's own RADIUS profile, the one VPN
// servers use for local users.
func (c *Client) DefaultRADIUSProfile(ctx context.Context) (RADIUSProfile, error) {
	list, err := c.ListRADIUSProfiles(ctx)
	if err != nil {
		return RADIUSProfile{}, err
	}
	for _, p := range list {
		if p.NoDelete {
			return p, nil
		}
	}
	return RADIUSProfile{}, fmt.Errorf("the router has no built-in RADIUS profile")
}

// flexInt decodes a number the router may send as a string.
type flexInt int

func (v *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*v = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("%s is not a number", b)
	}
	*v = flexInt(n)
	return nil
}

// RADIUSUser is a user of the router's own RADIUS server (Settings →
// Profiles → RADIUS → users), who can sign in to an L2TP VPN server (tunnel
// type TunnelTypeL2TP) and, with VLAN, to WPA-Enterprise Wi-Fi.
type RADIUSUser struct {
	ID               string  `json:"_id,omitempty"`
	Name             string  `json:"name"`
	Password         string  `json:"x_password"`
	TunnelType       flexInt `json:"tunnel_type,omitempty"`
	TunnelMediumType flexInt `json:"tunnel_medium_type,omitempty"`
	VLAN             string  `json:"vlan,omitempty"`
}

// IsVPNUser reports whether the user can sign in to an L2TP server.
func (u RADIUSUser) IsVPNUser() bool { return u.TunnelType == TunnelTypeL2TP }

// NewL2TPUser is a RADIUS user for L2TP VPN servers.
func NewL2TPUser(name, password string) RADIUSUser {
	return RADIUSUser{Name: name, Password: password, TunnelType: TunnelTypeL2TP, TunnelMediumType: TunnelMediumIPv4}
}

// decodeV2List decodes a v2 list response, either a bare array or one
// wrapped as {"data": [...]}.
func decodeV2List(raw json.RawMessage, out any) error {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		var env struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return err
		}
		raw = env.Data
		if len(raw) == 0 {
			return nil
		}
	}
	return json.Unmarshal(raw, out)
}

// ListRADIUSUsers returns the router's RADIUS users, with their passwords.
func (c *Client) ListRADIUSUsers(ctx context.Context) ([]RADIUSUser, error) {
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodGet, c.v2("/radius/users"), nil, &raw); err != nil {
		return nil, err
	}
	var out []RADIUSUser
	if err := decodeV2List(raw, &out); err != nil {
		return nil, fmt.Errorf("GET radius/users: unexpected response: %w", err)
	}
	if out == nil {
		out = []RADIUSUser{}
	}
	return out, nil
}

// CreateRADIUSUsers adds users (without IDs) and returns them as stored.
func (c *Client) CreateRADIUSUsers(ctx context.Context, users []RADIUSUser) ([]RADIUSUser, error) {
	if err := c.write(ctx, http.MethodPost, c.v2("/radius/users/batch_add"), users, nil); err != nil {
		return nil, err
	}
	return c.findRADIUSUsers(ctx, users)
}

// UpdateRADIUSUsers replaces users (with IDs), e.g. with a new password.
func (c *Client) UpdateRADIUSUsers(ctx context.Context, users []RADIUSUser) ([]RADIUSUser, error) {
	if err := c.write(ctx, http.MethodPost, c.v2("/radius/users/batch_update"), users, nil); err != nil {
		return nil, err
	}
	return c.findRADIUSUsers(ctx, users)
}

// DeleteRADIUSUsers deletes users by ID.
func (c *Client) DeleteRADIUSUsers(ctx context.Context, ids []string) error {
	return c.write(ctx, http.MethodPost, c.v2("/radius/users/batch_delete"), ids, nil)
}

// findRADIUSUsers lists the users and returns the stored versions of want,
// matched by ID or (for new users) name.
func (c *Client) findRADIUSUsers(ctx context.Context, want []RADIUSUser) ([]RADIUSUser, error) {
	all, err := c.ListRADIUSUsers(ctx)
	if err != nil {
		return nil, err
	}
	var out []RADIUSUser
	for _, w := range want {
		found := false
		for _, u := range all {
			if (w.ID != "" && u.ID == w.ID) || (w.ID == "" && u.Name == w.Name) {
				out = append(out, u)
				found = true
				break
			}
		}
		if !found {
			return out, fmt.Errorf("RADIUS user %q not found after saving", w.Name)
		}
	}
	return out, nil
}

// RADIUSServer is the router's own RADIUS server (Settings → Profiles →
// RADIUS → Default). It must be enabled before a VPN server can use local
// users (api.err.RadiusServerNotEnabled otherwise). Secret is the shared
// secret RADIUS clients (the router's own VPN servers, access points or
// other devices) use.
type RADIUSServer struct {
	Enabled               bool   `json:"enabled"`
	Secret                string `json:"x_secret"`
	AuthPort              int    `json:"auth_port"`
	AcctPort              int    `json:"acct_port"`
	TunneledReply         bool   `json:"tunneled_reply"`
	InterimUpdateInterval int    `json:"interim_update_interval"` // seconds
	ConfigureWholeNetwork bool   `json:"configure_whole_network"`
}

// DefaultRADIUSServer is the settings page's default: off, the standard
// ports, tunneled replies and hourly interim updates.
func DefaultRADIUSServer() RADIUSServer {
	return RADIUSServer{AuthPort: 1812, AcctPort: 1813, TunneledReply: true, InterimUpdateInterval: 3600}
}

// GetRADIUSServer returns the RADIUS server setting. A router where it was
// never set has none: that is DefaultRADIUSServer (off).
func (c *Client) GetRADIUSServer(ctx context.Context) (RADIUSServer, error) {
	var settings []struct {
		Key string `json:"key"`
		RADIUSServer
	}
	if err := c.classicGet(ctx, "/rest/setting", &settings); err != nil {
		return RADIUSServer{}, err
	}
	for _, s := range settings {
		if s.Key == "radius" {
			return s.RADIUSServer, nil
		}
	}
	return DefaultRADIUSServer(), nil
}

// SetRADIUSServer writes the RADIUS server setting, creating it if the
// router has none. Enabled, the server listens on the LAN (AuthPort and
// AcctPort, UDP).
func (c *Client) SetRADIUSServer(ctx context.Context, s RADIUSServer) error {
	body := map[string]any{"key": "radius", "enabled": s.Enabled, "x_secret": s.Secret, "auth_port": s.AuthPort,
		"acct_port": s.AcctPort, "tunneled_reply": s.TunneledReply, "interim_update_interval": s.InterimUpdateInterval,
		"configure_whole_network": s.ConfigureWholeNetwork}
	var env classicEnvelope
	return c.write(ctx, http.MethodPost, c.classic("/set/setting/radius"), body, &env)
}
