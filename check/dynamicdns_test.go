package check

import (
	"strings"
	"testing"

	"github.com/liketed/dreamrouter-go/unifi"
)

const tok = "1a2b3c4d-0000-4000-8000-0123456789ab"

func TestDynamicDNS(t *testing.T) {
	others := []unifi.DynamicDNS{{ID: "a", Interface: "wan", Service: "duckdns", HostName: "home.duckdns.org", Login: tok, Password: "unused"}}
	d := unifi.DynamicDNS{Service: " DuckDNS ", HostName: " cabin.duckdns.org ", Login: tok, Password: "unused"}
	if err := DynamicDNS(&d, others); err != nil || d.Service != "duckdns" || d.HostName != "cabin.duckdns.org" || d.Interface != "wan" {
		t.Fatalf("DynamicDNS: %+v %v", d, err)
	}
	same := unifi.DynamicDNS{ID: "a", Interface: "wan", Service: "duckdns", HostName: "home.duckdns.org", Login: tok, Password: "y"}
	if err := DynamicDNS(&same, others); err != nil {
		t.Fatalf("updating an entry against itself: %v", err)
	}
	cf := unifi.DynamicDNS{Service: "cloudflare", HostName: "home.example.com", Login: "example.com", Password: "t", Server: "ignored"}
	if err := DynamicDNS(&cf, nil); err != nil || cf.Server != "" {
		t.Fatalf("cloudflare: %+v %v", cf, err)
	}
	noip := unifi.DynamicDNS{Service: "noip", HostName: "home", Login: "me", Password: "pw"}
	if err := DynamicDNS(&noip, nil); err != nil {
		t.Fatalf("other services may use any host name: %v", err)
	}
	for _, tc := range []struct {
		d    unifi.DynamicDNS
		want string
	}{
		{unifi.DynamicDNS{Service: "nope", HostName: "h", Login: "l", Password: "p"}, "isn't one the router offers"},
		{unifi.DynamicDNS{Service: "noip", Interface: "eth4", HostName: "h", Login: "l", Password: "p"}, "must be an internet connection"},
		{unifi.DynamicDNS{Service: "noip", Interface: "wan12", HostName: "h", Login: "l", Password: "p"}, "must be an internet connection"},
		{unifi.DynamicDNS{Service: "noip", Login: "l", Password: "p"}, "needs a host name"},
		{unifi.DynamicDNS{Service: "noip", HostName: "h", Password: "p"}, "needs a username"},
		{unifi.DynamicDNS{Service: "noip", HostName: "h", Login: "l"}, "needs a password"},
		{unifi.DynamicDNS{Service: "cloudflare", HostName: "h", Password: "p"}, "needs a zone name"},
		{unifi.DynamicDNS{Service: "cloudflare", HostName: "h", Login: "l"}, "needs an API token"},
		{unifi.DynamicDNS{Service: "noip", HostName: "a b", Login: "l", Password: "p"}, "host name can't contain spaces"},
		{unifi.DynamicDNS{Service: "custom", HostName: "h", Login: "l", Password: "p"}, "custom service needs a server"},
		{unifi.DynamicDNS{Service: "duckdns", HostName: "HOME.duckdns.org", Login: tok, Password: "z"}, "already exists"},
		{unifi.DynamicDNS{Service: "duckdns", HostName: "home.duckdns.org", Login: "ffffffff-0000-4000-8000-0123456789ab", Password: "unused"}, "already exists"},
		// The mistakes the settings page lets through.
		{unifi.DynamicDNS{Service: "duckdns", HostName: "x.duckdns.org", Login: "nouser", Password: tok}, "login must be the account token"},
		{unifi.DynamicDNS{Service: "duckdns", HostName: "x", Login: tok, Password: "unused"}, "write the full name x.duckdns.org"},
		{unifi.DynamicDNS{Service: "duckdns", HostName: "x.example.com", Login: tok, Password: "unused"}, "must be a DuckDNS name"},
		{unifi.DynamicDNS{Service: "duckdns", HostName: "a.b.duckdns.org", Login: tok, Password: "unused"}, "must be a DuckDNS name"},
	} {
		d := tc.d
		if err := DynamicDNS(&d, others); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("DynamicDNS(%+v) = %v, want %q", tc.d, err, tc.want)
		}
	}
}

func TestDynamicDNSSecret(t *testing.T) {
	d := unifi.DynamicDNS{Service: "duckdns"}
	d.SetSecret(tok)
	if d.Login != tok || d.Password != "unused" || d.Secret() != tok {
		t.Fatalf("duckdns: %+v", d)
	}
	c := unifi.DynamicDNS{Service: "cloudflare", Login: "example.com"}
	c.SetSecret("cf-token")
	if c.Login != "example.com" || c.Password != "cf-token" || c.Secret() != "cf-token" {
		t.Fatalf("cloudflare: %+v", c)
	}
}
