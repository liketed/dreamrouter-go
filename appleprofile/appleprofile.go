// Package appleprofile writes Apple configuration profiles (.mobileconfig)
// that set up a VPN on macOS and iOS, so users don't type a server, account,
// password and shared secret by hand.
//
// Install a profile by opening it (macOS: then System Settings → General →
// Device Management; iOS: Settings → Profile Downloaded). Profiles are
// unsigned, so the system warns before installing. A profile holds the
// password and shared secret in clear text: send it only over a private
// channel, and delete it after installing.
//
// On macOS, start the VPN from System Settings or the menu bar: started from
// the command line (scutil --nc start), it can't read the shared secret from
// the System keychain and fails with "L2TP: incorrect user shared secret
// found".
package appleprofile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"strings"
)

// L2TP describes an L2TP over IPsec VPN.
type L2TP struct {
	Name         string // shown in Settings, e.g. "Home VPN"
	Server       string // host name or address, e.g. "home.duckdns.org"
	Account      string
	Password     string
	SharedSecret string // the server's IPsec pre-shared key
	// SendAllTraffic routes everything through the VPN (macOS "Send all
	// traffic over VPN connection"). Without it only the VPN's own subnet
	// goes through it, so the LAN behind the router may not be reachable.
	SendAllTraffic bool
	// Identifier is the profile's reverse-DNS identifier; installing a
	// profile with the same identifier replaces the old one. Default:
	// derived from Server and Account.
	Identifier string
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// uuid derives a stable UUID from name, so the same profile is written the
// same way each time (and tools like Terraform see no change).
func uuid(name string) string {
	sum := sha256.Sum256([]byte(name))
	b := sum[:16]
	b[6], b[8] = b[6]&0x0f|0x50, b[8]&0x3f|0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func identifier(server, account string) string {
	parts := strings.Split(strings.ToLower(server), ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	id := strings.Join(parts, ".") + ".vpn." + strings.ToLower(account)
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '-'
	}, id)
}

// Profile returns the configuration profile. The same L2TP gives the same
// bytes.
func (p L2TP) Profile() ([]byte, error) {
	for _, f := range []struct{ name, v string }{{"name", p.Name}, {"server", p.Server}, {"account", p.Account},
		{"password", p.Password}, {"shared secret", p.SharedSecret}} {
		if strings.TrimSpace(f.v) == "" {
			return nil, fmt.Errorf("an L2TP profile needs a %s", f.name)
		}
	}
	id := p.Identifier
	if id == "" {
		id = identifier(p.Server, p.Account)
	}
	all := "<integer>0</integer>"
	if p.SendAllTraffic {
		all = "<integer>1</integer>"
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.vpn.managed</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadIdentifier</key><string>%[1]s.l2tp</string>
      <key>PayloadUUID</key><string>%[2]s</string>
      <key>PayloadDisplayName</key><string>%[3]s</string>
      <key>UserDefinedName</key><string>%[3]s</string>
      <key>VPNType</key><string>L2TP</string>
      <key>PPP</key>
      <dict>
        <key>CommRemoteAddress</key><string>%[4]s</string>
        <key>AuthName</key><string>%[5]s</string>
        <key>AuthPassword</key><string>%[6]s</string>
        <key>TokenCard</key><false/>
      </dict>
      <key>IPSec</key>
      <dict>
        <key>AuthenticationMethod</key><string>SharedSecret</string>
        <key>LocalIdentifierType</key><string>KeyID</string>
        <key>SharedSecret</key><data>%[7]s</data>
      </dict>
      <key>IPv4</key>
      <dict>
        <key>OverridePrimary</key>%[8]s
      </dict>
    </dict>
  </array>
  <key>PayloadDisplayName</key><string>%[3]s</string>
  <key>PayloadDescription</key><string>L2TP over IPsec VPN to %[4]s for %[5]s.</string>
  <key>PayloadIdentifier</key><string>%[1]s</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>%[9]s</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadRemovalDisallowed</key><false/>
</dict>
</plist>
`, esc(id), uuid(id+".l2tp"), esc(p.Name), esc(p.Server), esc(p.Account), esc(p.Password),
		base64.StdEncoding.EncodeToString([]byte(p.SharedSecret)), all, uuid(id))
	return []byte(b.String()), nil
}
