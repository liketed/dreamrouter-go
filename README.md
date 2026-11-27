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
| [`unifi`](unifi) | API client: login (with retries while the router's login limit is reached), static DNS records, clients (DHCP reservations, device DNS names, names and notes, blocking), connected and recently seen devices, port forwarding rules, backups and restores (with the automatic backup schedule), SSH settings, networks (VLANs) and Wi-Fi networks, internet connections (WAN) and port roles, static routes, dynamic DNS, the router's status (`GetStatus`: versions, internet, load, clients, firmware, speed test), current DHCP leases, networks and their DHCP settings. Optional shared cache for concurrent readers. |
| [`check`](check) | Validation that mirrors the router's rules: DNS records of every type (per field or as a single error), MAC and IPv4 addresses, which network a reserved IP belongs to, network boot / TFTP values, port forwards (including the conflicts the router doesn't check), static routes and dynamic DNS entries. |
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

## Things to know about the router

These are behaviours of the router itself, found while building drctl and the provider:

- **Login limit.** The router allows 5 successful logins per minute by default
  (`success.login.limit.count` in `/usr/lib/ulp-go/config.props`, reset by firmware
  updates). Reuse one `Client`: it logs in once and keeps the session. With
  `LoginRetryTimeout`, it waits and retries when the limit is reached.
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
- This is the Network application's internal, undocumented API, the one its web UI
  uses. A UniFi Network update could change it.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
