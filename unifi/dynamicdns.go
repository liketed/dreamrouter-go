package unifi

import (
	"context"
	"fmt"
	"net/http"
)

// DynamicDNS is a dynamic DNS entry (Settings → Internet → a WAN → Dynamic
// DNS): the router keeps HostName at Service pointed at the internet
// connection's address. The router runs inadyn to do the updates.
//
// For most services Login and Password are the account's username and
// password or token. For DuckDNS, Login is the account token: inadyn's
// duckdns plugin sends the username as token= and ignores the password,
// which still can't be empty (any value, such as "unused"). For Cloudflare
// Login is the zone name and Password an API token. Server is only used by
// the "custom" service (and services whose update host can be changed), and
// is a host and path such as "www.duckdns.org/update?domains=%h&token=%p&ip=%i".
type DynamicDNS struct {
	ID        string `json:"_id,omitempty"`
	Interface string `json:"interface"` // "wan", "wan2", …
	Service   string `json:"service"`   // e.g. "duckdns", "cloudflare", "custom"
	HostName  string `json:"host_name"`
	Login     string `json:"login"`
	Password  string `json:"x_password"`
	Server    string `json:"server"`
}

// DynamicDNSServices are the services the router's settings page offers.
var DynamicDNSServices = []string{
	"afraid", "changeip", "cloudflare", "cloudxns", "custom", "ddnss", "dhis", "dnsexit",
	"dnsomatic", "dnspark", "dnspod", "dslreports", "dtdns", "duckdns", "duiadns", "dyn",
	"dyndns", "dynv6", "easydns", "freemyip", "googledomains", "loopia", "namecheap",
	"noip", "nsupdate", "ovh", "sitelutions", "spdyn", "strato", "tunnelbroker", "zoneedit",
}

// SecretInLogin reports whether service takes its secret (token) as the
// login instead of the password. inadyn's duckdns plugin sends the username
// as token= and ignores the password.
func SecretInLogin(service string) bool { return service == "duckdns" }

// Secret returns the entry's secret: the password, or for services that take
// it as the login (SecretInLogin), the login.
func (d DynamicDNS) Secret() string {
	if SecretInLogin(d.Service) {
		return d.Login
	}
	return d.Password
}

// SetSecret puts secret where the service reads it. For services that take it
// as the login, the password, which the router requires, is set to "unused".
// Set Service first.
func (d *DynamicDNS) SetSecret(secret string) {
	if SecretInLogin(d.Service) {
		d.Login, d.Password = secret, "unused"
		return
	}
	d.Password = secret
}

// ListDynamicDNS returns the dynamic DNS entries, with their passwords.
func (c *Client) ListDynamicDNS(ctx context.Context) ([]DynamicDNS, error) {
	var out []DynamicDNS
	if err := c.classicGet(ctx, "/rest/dynamicdns", &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []DynamicDNS{}
	}
	return out, nil
}

// CreateDynamicDNS creates a dynamic DNS entry. An empty Interface means
// "wan". Check it with check.DynamicDNS first: the settings page refuses
// duplicates and empty logins or passwords, which the API may not.
func (c *Client) CreateDynamicDNS(ctx context.Context, d DynamicDNS) (DynamicDNS, error) {
	if d.Interface == "" {
		d.Interface = "wan"
	}
	fields := map[string]any{"interface": d.Interface, "service": d.Service, "host_name": d.HostName,
		"login": d.Login, "x_password": d.Password, "server": d.Server}
	return c.writeDynamicDNS(ctx, http.MethodPost, "/rest/dynamicdns", fields)
}

// UpdateDynamicDNS changes fields of a dynamic DNS entry, e.g.
// {"login": newToken} for DuckDNS.
func (c *Client) UpdateDynamicDNS(ctx context.Context, id string, fields map[string]any) (DynamicDNS, error) {
	return c.writeDynamicDNS(ctx, http.MethodPut, "/rest/dynamicdns/"+id, fields)
}

// DeleteDynamicDNS deletes a dynamic DNS entry.
func (c *Client) DeleteDynamicDNS(ctx context.Context, id string) error {
	var env classicEnvelope
	return c.write(ctx, http.MethodDelete, c.classic("/rest/dynamicdns/"+id), nil, &env)
}

func (c *Client) writeDynamicDNS(ctx context.Context, method, path string, fields map[string]any) (DynamicDNS, error) {
	var env classicEnvelope
	if err := c.write(ctx, method, c.classic(path), fields, &env); err != nil {
		return DynamicDNS{}, err
	}
	var out []DynamicDNS
	if err := decodeClassic(method, path, env, &out); err != nil {
		return DynamicDNS{}, err
	}
	if len(out) == 0 {
		return DynamicDNS{}, fmt.Errorf("%s %s: empty response", method, path)
	}
	return out[0], nil
}
