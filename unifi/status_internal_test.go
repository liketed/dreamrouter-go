package unifi

import (
	"encoding/json"
	"testing"
)

func TestActiveWAN(t *testing.T) {
	for _, tc := range []struct{ name, device, wantGroup, wantPort string }{
		// As a Dream Router 7 with Internet 2 in use reports it.
		{"comment", `{"uplink":{"name":"ppp1","comment":"WAN2","physical_ports":[3]},
			"wan1":{"name":"eth3","port_idx":4},"wan2":{"name":"eth2","port_idx":3}}`, "WAN2", "eth2"},
		// No comment: the uplink's physical port.
		{"port", `{"uplink":{"name":"ppp1","physical_ports":[3]},
			"wan1":{"name":"eth3","port_idx":4},"wan2":{"name":"eth2","port_idx":3}}`, "WAN2", "eth2"},
		// Neither (older firmware): the first connection.
		{"neither", `{"uplink":{"name":"ppp0"},"wan1":{"name":"eth3"},"wan2":{"name":"eth2"}}`, "WAN", "eth3"},
		// A comment naming a connection the router doesn't have.
		{"unknown", `{"uplink":{"comment":"WAN3"},"wan1":{"name":"eth3","port_idx":4}}`, "WAN", "eth3"},
	} {
		var d rawDevice
		if err := json.Unmarshal([]byte(tc.device), &d); err != nil {
			t.Fatal(err)
		}
		if group, p := d.activeWAN(); group != tc.wantGroup || p.Name != tc.wantPort {
			t.Errorf("%s: %s %s, want %s %s", tc.name, group, p.Name, tc.wantGroup, tc.wantPort)
		}
	}
}
