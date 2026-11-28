package check

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/liketed/dreamrouter-go/unifi"
)

var (
	wanInterface = regexp.MustCompile(`^wan([2-9]|1[01])?$`)
	duckToken    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// DynamicDNS checks a dynamic DNS entry the way the router's settings page
// does: a known service, a WAN interface, a host name, a login and a password
// (the zone name and API token for Cloudflare), no spaces, and no other entry
// with the same service, interface, login, server and host name. For DuckDNS it
// also needs the token as the login and the full name (home.duckdns.org),
// which the settings page doesn't check. It trims the
// fields, fills in Interface "wan" and clears Server for Cloudflare, which
// doesn't use one.
func DynamicDNS(d *unifi.DynamicDNS, others []unifi.DynamicDNS) error {
	d.Service = strings.ToLower(strings.TrimSpace(d.Service))
	d.Interface = strings.ToLower(strings.TrimSpace(d.Interface))
	d.HostName = strings.TrimSpace(d.HostName)
	d.Login = strings.TrimSpace(d.Login)
	d.Password = strings.TrimSpace(d.Password)
	d.Server = strings.TrimSpace(d.Server)
	if d.Interface == "" {
		d.Interface = "wan"
	}
	if !slices.Contains(unifi.DynamicDNSServices, d.Service) {
		return fmt.Errorf("service %q isn't one the router offers (%s)", d.Service, strings.Join(unifi.DynamicDNSServices, ", "))
	}
	if !wanInterface.MatchString(d.Interface) {
		return fmt.Errorf("interface %q must be an internet connection: wan, wan2, … wan11", d.Interface)
	}
	cf := d.Service == "cloudflare"
	if cf {
		d.Server = ""
	}
	for _, f := range []struct{ name, v string }{
		{"a host name", d.HostName},
		{map[bool]string{true: "a zone name", false: "a username"}[cf], d.Login},
		{map[bool]string{true: "an API token", false: "a password"}[cf], d.Password},
	} {
		if f.v == "" {
			return fmt.Errorf("a dynamic DNS entry needs %s", f.name)
		}
	}
	for _, f := range []struct{ name, v string }{{"host name", d.HostName}, {"login", d.Login}, {"password", d.Password}, {"server", d.Server}} {
		if strings.ContainsFunc(f.v, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
			return fmt.Errorf("%s can't contain spaces or control characters", f.name)
		}
	}
	if d.Service == "duckdns" {
		if !duckToken.MatchString(d.Login) {
			return fmt.Errorf("for DuckDNS the login must be the account token (like 1a2b3c4d-…, from duckdns.org); the router sends the login as the token and ignores the password")
		}
		h := strings.ToLower(d.HostName)
		if !strings.Contains(h, ".") {
			return fmt.Errorf("write the full name %s.duckdns.org: with only %q the router can't look up the current address and updates on every run", d.HostName, d.HostName)
		}
		if !strings.HasSuffix(h, ".duckdns.org") || strings.Count(h, ".") != 2 {
			return fmt.Errorf("host name %q must be a DuckDNS name such as home.duckdns.org", d.HostName)
		}
	}
	if d.Service == "custom" && d.Server == "" {
		return fmt.Errorf("a custom service needs a server, such as www.duckdns.org/update?domains=%%h&token=%%p&ip=%%i")
	}
	for _, o := range others {
		if o.ID != "" && o.ID == d.ID {
			continue
		}
		// The login is the secret for some services (DuckDNS's token): a
		// second token for the same name is still the same entry.
		sameLogin := o.Login == d.Login || unifi.SecretInLogin(d.Service)
		if o.Service == d.Service && o.Interface == d.Interface && sameLogin &&
			strings.EqualFold(o.Server, d.Server) && strings.EqualFold(o.HostName, d.HostName) {
			return fmt.Errorf("a %s entry for %s on %s already exists", d.Service, d.HostName, d.Interface)
		}
	}
	return nil
}
