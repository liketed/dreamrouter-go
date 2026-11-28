package appleprofile

import (
	"encoding/base64"
	"encoding/xml"
	"strings"
	"testing"
)

func TestL2TPProfile(t *testing.T) {
	p := L2TP{Name: "Home VPN", Server: "home.duckdns.org", Account: "anne", Password: `p<a&ss"`, SharedSecret: "s3cret-key", SendAllTraffic: true}
	b, err := p.Profile()
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	// Well-formed XML, with the special characters escaped.
	dec := xml.NewDecoder(strings.NewReader(s))
	dec.Strict = false
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("not XML: %v", err)
		}
	}
	for _, want := range []string{
		"<string>com.apple.vpn.managed</string>", "<string>L2TP</string>",
		"<string>home.duckdns.org</string>", "<string>anne</string>", "<string>p&lt;a&amp;ss&#34;</string>",
		"<data>" + base64.StdEncoding.EncodeToString([]byte("s3cret-key")) + "</data>",
		"<key>OverridePrimary</key><integer>1</integer>",
		"<string>org.duckdns.home.vpn.anne</string>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("profile lacks %s", want)
		}
	}
	again, _ := p.Profile()
	if string(again) != s {
		t.Error("the same profile came out differently")
	}
	p.SendAllTraffic = false
	b, _ = p.Profile()
	if !strings.Contains(string(b), "<key>OverridePrimary</key><integer>0</integer>") {
		t.Error("SendAllTraffic false not written")
	}
	if _, err := (L2TP{Name: "x", Server: "s", Account: "a", Password: "p"}).Profile(); err == nil || !strings.Contains(err.Error(), "shared secret") {
		t.Fatalf("missing secret: %v", err)
	}
}
