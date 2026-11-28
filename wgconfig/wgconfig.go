// Package wgconfig writes WireGuard client configurations (.conf files), as
// the router's settings page offers for download: import one into the
// WireGuard app on macOS, iOS, Android, Windows or Linux, or show it as a QR
// code for a phone to scan.
//
// A configuration holds the client's private key: send it only over a
// private channel, and delete it after importing.
package wgconfig

import (
	"fmt"
	"net/netip"
	"strings"
)

// Client describes one WireGuard client of a server.
type Client struct {
	PrivateKey      string   // the client's
	Address         string   // the client's address in the server's subnet, e.g. "192.168.4.2"
	DNS             []string // DNS servers; the router's address on the subnet if none
	ServerPublicKey string
	PresharedKey    string // optional
	Endpoint        string // host:port clients connect to, e.g. "home.duckdns.org:51820"
	// AllowedIPs is what goes through the VPN; default everything
	// (0.0.0.0/0), to reach the LAN behind the router and use its connection.
	AllowedIPs []string
	MTU        int // 0 leaves it to the client
}

// Config returns the configuration file.
func (c Client) Config() (string, error) {
	for _, f := range []struct{ name, v string }{{"private key", c.PrivateKey}, {"address", c.Address},
		{"server public key", c.ServerPublicKey}, {"endpoint", c.Endpoint}} {
		if strings.TrimSpace(f.v) == "" {
			return "", fmt.Errorf("a WireGuard client configuration needs a %s", f.name)
		}
	}
	a, err := netip.ParseAddr(c.Address)
	if err != nil {
		return "", fmt.Errorf("address %q is not an IP address", c.Address)
	}
	addr := a.String() + "/32"
	if a.Is6() {
		addr = a.String() + "/128"
	}
	allowed := c.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0"}
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", addr)
	if len(c.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.DNS, ", "))
	}
	if c.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.ServerPublicKey)
	if c.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", c.PresharedKey)
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	return b.String(), nil
}
