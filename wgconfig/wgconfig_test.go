package wgconfig

import (
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	got, err := Client{PrivateKey: "cPriv=", Address: "192.168.4.2", DNS: []string{"192.168.4.1"}, ServerPublicKey: "sPub=",
		PresharedKey: "psk=", Endpoint: "home.duckdns.org:51820"}.Config()
	if err != nil {
		t.Fatal(err)
	}
	want := `[Interface]
PrivateKey = cPriv=
Address = 192.168.4.2/32
DNS = 192.168.4.1

[Peer]
PublicKey = sPub=
PresharedKey = psk=
AllowedIPs = 0.0.0.0/0
Endpoint = home.duckdns.org:51820
`
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	split, _ := Client{PrivateKey: "k", Address: "192.168.4.3", ServerPublicKey: "s", Endpoint: "h:1", AllowedIPs: []string{"192.168.1.0/24", "192.168.4.0/24"}}.Config()
	if !strings.Contains(split, "AllowedIPs = 192.168.1.0/24, 192.168.4.0/24\n") || strings.Contains(split, "DNS") || strings.Contains(split, "PresharedKey") {
		t.Fatalf("split tunnel:\n%s", split)
	}
	if _, err := (Client{PrivateKey: "k", Address: "nope", ServerPublicKey: "s", Endpoint: "h:1"}).Config(); err == nil {
		t.Fatal("bad address accepted")
	}
	if _, err := (Client{Address: "1.2.3.4", ServerPublicKey: "s", Endpoint: "h:1"}).Config(); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("no private key: %v", err)
	}
}
