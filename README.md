# dreamrouter-go

Go packages for managing a UniFi Dream Router 7 (or other UniFi OS gateway): static
DNS records, DHCP reservations, device DNS names, clients (connected devices, names,
notes, blocking) and network DHCP settings (network boot, TFTP server), through the UniFi Network application's API.

It is the shared code behind:

- [drctl](https://github.com/liketed/drctl), a command-line tool, and
- [terraform-provider-dreamrouter](https://github.com/liketed/terraform-provider-dreamrouter),
  a Terraform/OpenTofu provider.

```bash
go get github.com/liketed/dreamrouter-go
```

| Package | Contents |
|---|---|
| [`unifi`](unifi) | API client: login (with retries while the router's login limit is reached), static DNS records, clients (DHCP reservations, device DNS names, names and notes, blocking), connected and recently seen devices, port forwarding rules, backups and restores (with the automatic backup schedule), SSH settings, networks (VLANs) and Wi-Fi networks, internet connections (WAN) and port roles, static routes, dynamic DNS, WireGuard and L2TP VPN servers with their users, the RADIUS server, saved login sessions, the router's status (`GetStatus`: versions, internet, load, clients, firmware, speed test), current DHCP leases, networks and their DHCP settings. Optional shared cache for concurrent readers. |
| [`check`](check) | Validation that mirrors the router's rules: DNS records of every type (per field or as a single error), MAC and IPv4 addresses, which network a reserved IP belongs to, network boot / TFTP values, port forwards (including the conflicts the router doesn't check), static routes, dynamic DNS entries, L2TP and WireGuard servers, VPN and WireGuard users and RADIUS secrets. |
| [`appleprofile`](appleprofile) | Apple configuration profiles (.mobileconfig) that set up an L2TP VPN on macOS and iOS. |
| [`wgconfig`](wgconfig) | WireGuard client configurations (.conf) for the WireGuard app on every platform. |
| [`fakerouter`](fakerouter) | An in-memory fake of the router's API for tests, with the router's error codes and login limit. |

## Example

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/liketed/dreamrouter-go/check"
	"github.com/liketed/dreamrouter-go/unifi"
)

func main() {
	c, err := unifi.New(unifi.Config{
		Host:               "192.168.1.1",
		Username:           "admin", // a local UniFi OS account, not a UI.com SSO account
		Password:           os.Getenv("UNIFI_PASS"),
		InsecureSkipVerify: true, // the router's certificate is self-signed out of the box
		LoginRetryTimeout:  2 * time.Minute,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()

	rec := unifi.DNSRecord{RecordType: "A", Key: "nas.home.internal", Value: "192.168.1.50", Enabled: true}
	if err := check.DNSRecord(&rec); err != nil {
		log.Fatal(err)
	}
	if _, err := c.CreateDNS(ctx, rec); err != nil && !unifi.HasCode(err, unifi.CodeDNSRecordAlreadyExists) {
		log.Fatal(err)
	}

	records, err := c.ListDNS(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range records {
		fmt.Println(r.RecordType, r.Key, r.Value)
	}
}
```

### Dynamic DNS

```go
// List the entries (passwords included).
entries, err := c.ListDynamicDNS(ctx)

// Create one: DuckDNS takes the account token as the login.
d := unifi.DynamicDNS{
	Service:  "duckdns",
	HostName: "home.duckdns.org",
	Login:    os.Getenv("DUCKDNS_TOKEN"),
	Password: "unused", // ignored by DuckDNS, but required
	// Interface defaults to "wan"; Server is only for "custom".
}
if err := check.DynamicDNS(&d, entries); err != nil {
	log.Fatal(err)
}
d, err = c.CreateDynamicDNS(ctx, d)

// Change fields of an entry, e.g. a new token.
d, err = c.UpdateDynamicDNS(ctx, d.ID, map[string]any{"login": newToken})

// Delete it.
err = c.DeleteDynamicDNS(ctx, d.ID)
```

`unifi.DynamicDNSServices` lists the services the settings page offers (`duckdns`,
`cloudflare`, `noip`, `dynv6`, `custom`, …). A Cloudflare entry is
`{Service: "cloudflare", HostName: "home.example.com", Login: "example.com", Password: apiToken}`;
a custom one sets `Server`, e.g. `www.duckdns.org/update?domains=%h&token=%p&ip=%i`.

### L2TP VPN server

```go
// Local VPN users need the router's own RADIUS server.
rs, _ := c.GetRADIUSServer(ctx)
if !rs.Enabled {
	rs.Enabled, rs.Secret = true, randomSecret(32) // 1-48 printable characters
	if err := c.SetRADIUSServer(ctx, rs); err != nil {
		log.Fatal(err)
	}
}

// Use a connection that is up: a server on one without an address doesn't start.
st, _ := c.WANStatusOf(ctx, "wan")
fmt.Println(st.Up, st.IP, st.Active)

networks, _ := c.ListNetworks(ctx)
servers, _ := c.ListVPNServers(ctx)
spec := unifi.L2TPServerSpec{
	Name:         "Home VPN",
	Enabled:      true,              // opens UDP 500 and 4500 (IKE) and ESP on the connection
	Subnet:       "192.168.3.1/24",  // the router's address on the VPN clients' network
	PreSharedKey: randomSecret(32),  // shared by every user
	Interface:    "wan",
}
if err := check.L2TPServer(&spec, "", networks, servers); err != nil {
	log.Fatal(err)
}
srv, err := c.CreateL2TPServer(ctx, spec)

// Users (RADIUS users with the L2TP tunnel type).
users, _ := c.ListRADIUSUsers(ctx)
u := unifi.NewL2TPUser("anne", randomSecret(20))
if err := check.RADIUSUser(&u, users); err != nil {
	log.Fatal(err)
}
created, err := c.CreateRADIUSUsers(ctx, []unifi.RADIUSUser{u})

// A profile that sets the VPN up on a Mac, iPhone or iPad.
profile, err := appleprofile.L2TP{Name: "Home VPN", Server: "home.duckdns.org", Account: u.Name,
	Password: u.Password, SharedSecret: srv.PreSharedKey, SendAllTraffic: true}.Profile()

// Later: a new pre-shared key, a disabled server, a new password, removal.
c.UpdateVPNServer(ctx, srv.ID, map[string]any{"x_ipsec_pre_shared_key": newKey})
c.UpdateVPNServer(ctx, srv.ID, map[string]any{"enabled": false})
created[0].Password = newPassword
c.UpdateRADIUSUsers(ctx, created)
c.DeleteRADIUSUsers(ctx, []string{created[0].ID})
c.DeleteVPNServer(ctx, srv.ID)
```

### WireGuard VPN server

```go
port, _ := c.SuggestWireGuardPort(ctx) // usually 51820
spec := unifi.WireGuardServerSpec{Name: "WireGuard VPN", Enabled: true, Subnet: "192.168.4.1/24", Port: port, Interface: "wan"}
if err := check.WireGuardServer(&spec, "", networks, servers); err != nil {
	log.Fatal(err)
}
srv, err := c.CreateWireGuardServer(ctx, spec) // makes the server's key pair

// A device: its key pair is made here; the router gets only the public key.
users, _ := c.ListWireGuardUsers(ctx, srv.ID)
ip, _ := check.FreeWireGuardAddress(srv, users)
private, public, _ := unifi.NewWireGuardKeyPair()
psk, _ := unifi.NewWireGuardPresharedKey()
u := unifi.WireGuardUser{Name: "anne-phone", InterfaceIP: ip, PublicKey: public, PresharedKey: psk}
if err := check.WireGuardUser(&u, srv, users); err != nil {
	log.Fatal(err)
}
created, err := c.CreateWireGuardUsers(ctx, srv.ID, []unifi.WireGuardUser{u})

// Its configuration, to import into the WireGuard app. This is the only
// chance: the router never has the private key.
conf, _ := wgconfig.Client{PrivateKey: private, Address: ip, DNS: []string{"192.168.4.1"},
	ServerPublicKey: srv.WireGuardPublicKey, PresharedKey: psk,
	Endpoint: fmt.Sprintf("home.duckdns.org:%d", srv.LocalPort)}.Config()

// Later: new keys (UpdateWireGuardUsers), removal, the server's port or connection.
c.DeleteWireGuardUsers(ctx, srv.ID, []string{created[0].ID})
c.UpdateVPNServer(ctx, srv.ID, map[string]any{"local_port": 51830, "wireguard_interface": "wan2"})
```

### The router's HTTPS certificate

Replace the router's self-signed `unifi.local` certificate with one from your own CA, for
its web interface and API:

```go
crt, _ := os.ReadFile("gw.home.internal.crt") // may be followed by intermediates
key, _ := os.ReadFile("gw.home.internal.key") // RSA or EC, no passphrase

// Stops on what the router would refuse; warns about what browsers would
// (over 825 days for Apple devices, no serverAuth usage, address not covered).
warnings, err := check.Certificate(string(crt), string(key), "192.168.1.1")
if err != nil {
	log.Fatal(err)
}
cert, err := c.UploadCertificate(ctx, "gw.home.internal", string(crt), string(key))
err = c.SetCertificateActive(ctx, cert.ID, true) // the web server reloads; nothing restarts

list, _ := c.ListCertificates(ctx)  // Active, DNSNames(), ValidTo, ...
c.SetCertificateActive(ctx, cert.ID, false) // back to the router's own certificate
c.DeleteCertificate(ctx, cert.ID)
```

Once the router serves a certificate from your CA, clients can verify it instead of
skipping the check, even on machines that don't trust the CA:

```go
ca, _ := os.ReadFile("ca.crt") // the CA's certificate (public), not its key
c, err := unifi.New(unifi.Config{
	Host:      "gw.home.internal", // a name or address the router's certificate covers
	Username:  "admin",
	Password:  os.Getenv("UNIFI_PASS"),
	CACertPEM: ca, // verify against this CA only; InsecureSkipVerify is ignored
})
```

A router certificate the CA didn't sign, or an address it doesn't cover, is then an error
that says which.

### IPv6

Give an internet connection IPv6 with prefix delegation, then a network a /64 of it:

```go
wans, _ := c.ListWANs(ctx)
w := wans[1] // e.g. Internet 2
v6 := unifi.WANIPv6{Mode: unifi.IPv6DHCPv6, Delegation: unifi.DelegationPD, PDSizeAuto: true}
if err := check.WANIPv6(&v6); err != nil {
	log.Fatal(err)
}
c.UpdateWAN(ctx, w.ID, v6.Fields()) // the connection reconnects

networks, _ := c.ListNetworks(ctx)
wans, _ = c.ListWANs(ctx)
lan := networks[0]
v := unifi.NetworkIPv6{IPv6Type: unifi.LANIPv6PD, PDInterface: unifi.WANInterfaceName(w.NetworkGroup), PDPrefixIDAuto: true}
if err := check.NetworkIPv6(&v, lan.ID, networks, wans); err != nil {
	log.Fatal(err) // e.g. the connection doesn't delegate its prefix, or the prefix ID is taken
}
c.UpdateNetwork(ctx, lan.ID, v.Fields())

wanV6, lanV6, _ := c.IPv6Status(ctx) // live: {"WAN2": ["2001:db8:2200::"]}, [{Default [2001:db8:2200::1/64] ...}]
```

## Things to know about the router

These are behaviours of the router itself, found while building drctl and the provider:

- **Login limit.** The router allows 5 successful logins per minute by default
  (`success.login.limit.count` in `/usr/lib/ulp-go/config.props`, reset by firmware
  updates). Reuse one `Client`: it logs in once and keeps the session. With
  `LoginRetryTimeout`, it waits and retries when the limit is reached.
- **Saved sessions.** `Client.Session()` returns the session (the `TOKEN` cookie and CSRF
  token) once logged in; pass it as `Config.Session` to a later client to skip the login.
  If the router has ended it, the client logs in again, or without a `Password` returns
  `ErrSessionEnded`. `Client.Logout` ends it on the router. A saved session is as good as
  the password until it ends: store it like one.
- **No single-record reads.** The API can only list all DNS records (or clients), so
  `GetDNS` and `GetClient` list and search. Set `CacheTTL` when many readers run at once.
- **Record types:** A, AAAA, CNAME, MX, NS, SRV and TXT. NS values are IP addresses: the
  router implements NS records as conditional forwarders. TXT values may only have
  double quotes around the whole value, and at most 255 characters per line.
- **DHCP reservations** are stored on the client (`use_fixedip`, `fixed_ip`,
  `network_id`). A device's DNS name (`local_dns_record`) is only served while it has a
  fixed IP. Clearing `use_fixedip` keeps the device; `ForgetClient` removes it entirely.
- **Network boot** (`dhcpd_boot_*` on a network) becomes dnsmasq's
  `dhcp-boot=...,FILE,,SERVER`; the TFTP server (`dhcpd_tftp_server`, option 66) is handed
  out whenever set, even with network boot off. The router won't accept an empty boot
  file once one is stored, and it accepts commas, spaces and host names that would break
  the dnsmasq line, so validate with `check.Boot` and `check.TFTPServer`. There are no
  per-device boot settings: reservations only hold a MAC address and IP.
- **Blocking** (`BlockClient`) accepts any value: an unknown MAC address, or something
  that isn't a MAC address at all, returns success and creates a new, blocked client
  entry. Validate with `check.MAC` and check the device exists first.
- **Connected devices** (`ListActiveClients`) and recently seen ones
  (`ListOfflineClients`) carry the live details: connection, signal, traffic, uptime.
  Traffic is counted from the network's side: `TxBytes` is what the device downloaded.
- **Port forwarding** (`rest/portforward`): the router accepts duplicate ports, reversed
  ranges, forwards to addresses outside the LANs or to the router itself, and WAN
  interfaces that don't exist. It stores a rule without an enabled setting if `enabled`
  is left out, and only translates a single port: a range or list must be forwarded to
  the same ports. Use `check.PortForward` before writing.
- **Backups.** `DownloadBackup` makes a fresh backup (`cmd/backup` `backup`, then
  `/dl/backup/<version>.unf`); automatic ones are listed with `list-backups` and
  downloaded from `/dl/autobackup/<file>`. The files are encrypted `.unf` archives of
  all the Network application's settings, including password hashes and Wi-Fi keys.
- **Restores take two steps.** `UploadBackup` posts the file to `/upload/backup`; the
  router checks it (`api.err.InvalidBackup` otherwise) and returns a `backup_id` with
  the backup's version and sites, without changing anything. `RestoreBackup` then sends
  `cmd/backup` `restore` with that ID. The Network application restarts and its API is
  unavailable for about a minute; routing and connected devices carry on. (An unknown
  `backup_id` makes the router fail with HTTP 500.)
- **Console backups** (`/api/backup/...`, all apps and UniFi OS users) need the console
  owner's account; a local admin gets `ACTION_FORBIDDEN`.
- **SSH.** There are two settings. SSH to the router itself is UniFi OS's: `ssh` in
  `GET /api/system`, changed with `PATCH /api/system` `{"ssh":{"enabled":…}}` (the root
  password is set separately, with `POST /api/system/ssh/setpassword`, not wrapped
  here). SSH to adopted devices is the Network `mgmt` setting (`x_ssh_enabled`,
  `x_ssh_username`, …); **every write of `mgmt` gives it a new `x_api_token`**, even an
  unchanged one, so `SetDevicesSSH` only writes when something changes.
- **Networks** (`rest/networkconf`): the router checks overlapping subnets, VLANs in
  use (and 1 or 4095), DHCP ranges and the subnet form (the router's address, e.g.
  `192.168.30.1/24`), but accepts duplicate names and public subnets. **The VLAN ID comes
  back as a number** (older versions: a string); `unifi.VLANID` reads both.
- **Wi-Fi networks** (`rest/wlanconf`): the router rejects passwords under 8 characters,
  names over 32 bytes and unknown networks, but accepts duplicate names and 64-character
  passwords that aren't hex. **Every create, change or delete makes the access points
  re-apply their settings**, which disconnects Wi-Fi devices on every Wi-Fi network for
  about 15–30 seconds (even creating a disabled one).
- **Internet connections** are networks with purpose `wan` (`wan_type` pppoe/dhcp/static,
  `wan_username`, `x_wan_password`, `wan_vlan_enabled`/`wan_vlan`, `wan_dns_preference` and
  `wan_dns1`/`2`, `wan_ip`/`netmask`/`gateway`). The router checks them well (PPPoE
  credentials, VLAN 1–4094, a gateway for static). **Which port each connection uses** is
  the router device's `ethernet_overrides` (interface → `WAN`, `WAN2` or `LAN`), changed
  with `PUT rest/device/{id}`; the web UI numbers ports from 1 (Port 3 is `eth2`). Right
  after a change the router still reports the old link state for several seconds, so
  wait before judging whether a connection came back.
- **The primary connection** is the one with `wan_failover_priority` 1 that isn't
  `failover-only`. The router refuses two connections with the same priority
  (`api.err.WanFailOverPriorityAlreadyExists`), so `SetPrimaryWAN` swaps in three steps via a
  free priority. The device's `uplink` shows the connection traffic actually uses
  (`ActiveWAN`); it catches up some seconds after traffic moves.
- **Static routes** (`rest/routing`, `static-route_network`, `static-route_nexthop`,
  `static-route_distance`, type `nexthop-route`): the router checks the network form, routes
  to its own networks, duplicate networks, distances (1–255) and default routes, but
  accepts next hops it can't reach, itself as next hop, and duplicate names. Use
  `check.StaticRoute` first.
- **Dynamic DNS** (`rest/dynamicdns`: `interface` `wan`…`wan11`, `service`, `host_name`,
  `login`, `x_password`, `server`): the router runs inadyn for each entry, writing
  `/run/ddns-<iface>-inadyn.conf` (e.g. `ppp0` for PPPoE) and restarting it a few seconds
  after a change; its log is `journalctl -t inadyn`. **For DuckDNS the token goes in
  `login`**: inadyn's duckdns plugin sends the username as `token=` and ignores the
  password, which still can't be empty. Use the full name (`home.duckdns.org`): with a bare
  `home` inadyn can't resolve it to compare addresses and forces an update every run. For
  Cloudflare `login` is the zone name and `x_password` an API token. The settings page
  refuses duplicates and empty logins or passwords; use `check.DynamicDNS` first.
  Lists include each entry's login and password in full, so treat them as secrets.
- **VPN servers** are networks (`rest/networkconf`) with `purpose` `remote-user-vpn` and a
  `vpn_type` (`l2tp-server`, `wireguard-server`, `openvpn-server`); `ListNetworks` returns
  them too, so use `Network.IsLAN` for LANs (the VPN clients' subnet is not one). An L2TP
  server has `l2tp_interface` (`wan`, `wan2`), `l2tp_local_wan_ip` (`any` follows a changing
  address), `x_ipsec_pre_shared_key`, `radiusprofile_id`, `ip_subnet` and
  `dhcpd_start`/`dhcpd_stop` for the clients; the router adds a firewall zone. Lists return the
  pre-shared key.
- **Enabled, an L2TP server** makes the router accept IKE (UDP 500, 4500) and ESP from the
  internet, and L2TP (UDP 1701) only inside IPsec; it runs strongSwan and xl2tpd. On a
  connection without an address it doesn't start (`journalctl` shows "AddressSelector is not
  ready: pppN is not ready"): check `WANStatusOf`. The router doesn't answer pings on its
  address in the VPN subnet; clients reach it on its LAN address.
- **VPN users** are RADIUS users (`/v2/api/site/{site}/radius/users`, changed with POSTs to
  `batch_add`, `batch_update` and `batch_delete`, the last with a list of IDs) with
  `tunnel_type` 3 (L2TP) and `tunnel_medium_type` 1 (IPv4), which the router stores as strings.
  Lists return passwords. Users aren't tied to a server: every L2TP user can sign in to it.
- **WireGuard servers** are `remote-user-vpn` networks with `vpn_type` `wireguard-server`,
  `local_port`, `x_wireguard_private_key` and `wireguard_public_key` (made by the client:
  the settings page makes the key pair in the browser), `wireguard_interface`,
  `wireguard_local_wan_ip` `any` and `vpn_binding_mode` `interface` (what the page uses for
  `any` on PPPoE). They need no RADIUS server, and a router can have several. Enabled, the
  router creates `wgsrvN` a few seconds later and listens on the connection's address.
- **OpenVPN servers** are `remote-user-vpn` networks with `vpn_type` `openvpn-server`,
  `local_port`, `vpn_protocol` **`TCP` or `UDP` in capitals** (lower case is refused as
  `api.err.InvalidPayload`; the log says "Pattern not matched"), `openvpn_interface`,
  `openvpn_local_wan_ip`, `openvpn_compression_disabled` and `radiusprofile_id`: users are
  the RADIUS users, the same as L2TP's, so the RADIUS server must be on. The router makes a
  CA, server and shared client certificates, and serves the clients' file at
  `/v2/api/site/{site}/vpn/openvpn/{id}/configuration` (plain text); right after creating a
  server the file comes without them for a few seconds (`OpenVPNClientConfig` waits). Its
  server pushes only a route to the LAN and DNS: add `redirect-gateway def1`
  (`OpenVPNFullTunnel`), or iPhones and Macs don't resolve LAN names. TCP 22, 80, 443 and
  8443 are the router's own (nginx listens on 443 on every interface): `check.OpenVPNServer`
  refuses them. The server is configured with `reneg-sec 0`, and passwords are checked only
  when a client connects: deleting a user doesn't end its open session (disabling the server
  does).
- **WireGuard users** (`/v2/api/site/{site}/wireguard/{server}/users`: `POST …/users/batch`
  adds, `PUT …/users/batch` replaces, `POST …/users/batch_delete` takes IDs) have `name` (up
  to 32 characters), `interface_ip`, `public_key`, `preshared_key` and `allowed_ips`. The
  router stores no private key, so a client's configuration can only be written when its
  keys are made; `network/port-suggest?service=wireguard&protocol=udp` suggests a port.
- **The RADIUS server** (`radius` setting, written with `POST set/setting/radius`, which also
  creates it on a router where it was never set) must be enabled before a VPN server can use
  local users: otherwise `api.err.RadiusServerNotEnabled`. Enabled, freeradius listens on UDP
  1812 and 1813 on every interface a few seconds later; the firewall drops them from the
  internet. Local users use the RADIUS profile with `attr_no_delete` ("Default").
- **Status** (`GetStatus`) combines `stat/health`, `stat/sysinfo` and the router's entry
  in `stat/device`. Some numbers come as strings (CPU `"13.9"`), others as numbers, and
  the access point and switch counts include the router's built-in Wi-Fi and switch.
- **Notes**: clearing a note (`note: ""`) works, but the router keeps `noted` set.
- **DHCP options** on a network (`dhcpd_dns_enabled` + `dhcpd_dns_1`..`4`,
  `dhcpd_leasetime`, `dhcpd_ntp_enabled` + `dhcpd_ntp_1`/`2`, `domain_name`): the router
  stores anything in the DNS fields (host names, lists, IPv6, gaps) and accepts lease
  times from 0 seconds to a year; it does check NTP servers (IP addresses) and domain
  names (no spaces or commas). Use `check.DHCPDNS`, `check.LeaseTime`, `check.NTPServers`
  and `check.DomainName`, and `unifi.DNSFields` / `unifi.NTPFields` to build updates.
- **Propagation.** Changes reach the router's DNS and DHCP server (dnsmasq) about
  10–20 seconds after the API call returns.
- **IPv6** lives in the same `networkconf` entries: `wan_type_v6`,
  `ipv6_wan_delegation_type`, `wan_dhcpv6_pd_size(_auto)` on connections, and
  `ipv6_interface_type`, `ipv6_pd_interface`, `ipv6_pd_prefixid(_auto_enabled)` on
  networks. The live state is in `stat/device`: `wanN.ipv6` (the connection's addresses)
  and `network_table[].ipv6_subnets` (each network's /64; its prefix ID is a number
  there and a hex string in the settings). The delegated prefix itself (e.g. a /56) isn't
  reported. The router checks IPv6 itself with `api.err.Pd*` codes, e.g. a network can't
  use a prefix unless its connection gets IPv6 by DHCPv6 (`PdRequiresDhcpv6Wan`).
  Changing a connection's IPv6 makes it reconnect (PPPoE restarts with `+ipv6`).
- **Certificates** are UniFi OS's (`/api/userCertificates`), not the Network
  application's. Only the **Owner** and **Super Administrators** may use them: an
  Administrator, or a custom role such as full Network access, gets HTTP 403. The router refuses a certificate
  without a host name in its Common Name or DNS names, an expired one, a key that isn't
  the certificate's, keys other than RSA and EC, and a second certificate with the same
  name or fingerprint (errors `USER_CERTIFICATE_*`). Fetching one certificate by ID
  returns its **private key**, so `FindCertificate` searches the list (which doesn't)
  instead. Deleting the active certificate switches back to the router's own.
- This is the Network application's internal, undocumented API, the one its web UI
  uses. A UniFi Network update could change it.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
