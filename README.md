# connstats

An OpenWrt package feed with two packages:

- `connstats`: a small C daemon that records, for each LAN device, its outbound connections: destination name, protocol and port, connection count, bytes out and in, first and last seen. It exposes the result on the `connstats` ubus object.
- `luci-app-connstats`: a read-only LuCI app (Status / Connection Stats, Services / Connection Stats for the settings).

Developed and tested on an MT7622 router (OpenWrt 25.12, apk, fw4/nftables, basic dnsmasq). The design keeps flash, RAM and CPU use small: no new C++, no large libraries, no per-packet work in userspace.

## Layout

```
connstats/                  daemon package (Makefile, src/, files/)
luci-app-connstats/         LuCI app (JS views, menu, rpcd ACL)
```

Add it to a buildroot with `src-link connstats /path/to/this/repo` in `feeds.conf`, then `./scripts/feeds update connstats && ./scripts/feeds install -a -p connstats`.

Host-side unit tests (DNS reply parser, device tables, persistence, relabelling, device identity, flow handling for IPv4 and IPv6, resolver labels, label priority, the TLS ClientHello parser and its reassembly, reverse DNS, and the name map files), built with AddressSanitizer and UBSan: `make -C connstats/src test`.

## Decisions

### Conntrack engine taken from nlbwmon

The conntrack code is derived from [nlbwmon](https://github.com/jow-/nlbwmon) by Jo-Philipp Wich (ISC licence, commit 29236be, the one the OpenWrt feed pins). `connstats/src/ct.c` is adapted from `nfnetlink.c` and `connstats/src/neigh.c` from `neigh.c`; both keep the original ISC copyright header. What is reused:

- libnl-tiny + libubox, no libnetfilter-conntrack.
- Subscription to the conntrack NEW and DESTROY multicast groups, handled from uloop.
- The periodic `IPCTNL_MSG_CT_GET_CTRZERO` dump, which returns the counters and zeroes them in one step, so every read is a delta.
- The convention that a NEW event counts one connection and a DESTROY event or dump only adds bytes. A DESTROY or dump that adds no bytes (an idle flow, or a flow in TIME_WAIT whose bytes an earlier dump already took) is ignored: it creates no device or row and does not move `last_seen`, which is therefore the last time something was counted.
- The RTM_GETNEIGH based IP to MAC lookup (IPv4 and IPv6 neighbours).

Changes: IPv4 and IPv6 (see "IPv6"), a separate netlink socket for the dump (nlbwmon shares one with the events), flows are handed to a callback, and the whole neighbour table is cached with one dump per second at most instead of one dump per lookup. The 1 MiB receive buffer for the event socket is requested within `net.core.rmem_max` first and then raised with `SO_RCVBUFFORCE` (the daemon runs as root); if that fails the clamp is logged at info level.

### Counter semantics, and why the package conflicts with nlbwmon

`CT_GET_CTRZERO` zeroes the per-flow byte counters of the whole system when it reads them. Whoever reads last gets the bytes. Two programs doing this (connstats and nlbwmon) would each see only a part of the traffic, so the package declares `CONFLICTS:=nlbwmon`. The same holds for anything else that zeroes conntrack counters.

Per flow, the counters are those of the original direction (LAN device to remote: bytes out) and the reply direction (bytes in). A connection is counted once per flow:

- On its NEW event, normally.
- Otherwise on the first counter dump (or DESTROY) that carries bytes for it: a flow that was open before the daemon started, whose NEW event was lost to a netlink buffer overflow, or that was still open when the table was reset (midnight, `reset`), would otherwise show bytes with 0 connections. The flow is remembered, so later dumps do not count it again, and a flow that had a NEW event is already remembered and is never counted twice.
- Exception: on the first dump after a start that loaded saved state, the flows found are remembered but not counted, since they were counted before the restart. A start with no state (or only an earlier day's, which becomes history) counts them.

The memory is `flowset.c`: the 32 bit conntrack id (`CTA_ID`) of each remembered flow in an open addressing table, 5 bytes per slot at most 3/4 full, so about 1 KB per 150 flows (a few KB on a home network) and never more than 80 KB (8192 flows, `flows_remembered` in ubus `status`). Ids leave the set on DESTROY, and a successful complete dump forgets the ids it did not list (a lost DESTROY). When the set is full a dumped flow that is not in it is not counted, rather than counted again at every dump. A zero-byte dump of an unknown flow is not counted until it has bytes, so idle leftovers create no rows. Flows of unselected devices are remembered too, so a device selected later has its open flows counted once. The set is cleared on a full reset and at midnight, so a flow that lives across midnight counts once in each day it carries bytes. The init script and a sysctl file (`/etc/sysctl.d/12-connstats.conf`) set `net.netfilter.nf_conntrack_acct=1`, otherwise there are no byte counters. Conntrack events must be on (`nf_conntrack_events=2`, the router default).

The router's own traffic is not counted: only flows whose source is a LAN address of another device (not one of the router's own addresses) are recorded, and an address-keyed row of the router left by older saved state is discarded at start and at the next refresh.

Only outbound flows count: the original source must be a LAN device (for IPv4 an address in a LAN subnet, for IPv6 a neighbour on a LAN interface, see "IPv6") and the original destination must not be LAN, private (10/8, 172.16/12, 192.168/16), loopback, link-local, multicast, broadcast or reserved (IPv6: only global unicast, 2000::/3, that is not one of the router's own addresses and not a LAN neighbour counts). Flows started from outside (port forwards) are ignored.

### Flow offloading caveat

If software or hardware flow offloading is turned on in the firewall, offloaded flows bypass the conntrack accounting: their bytes are not counted accurately (they are mostly missing after the first packets). This setup has offloading off; keep it off if the numbers matter.

### Destination names from DNS replies via NFLOG

Conntrack only knows IP addresses. To label destinations with the name the client asked for, DNS replies are copied to userspace:

- Two fw4 drop-ins, `/usr/share/nftables.d/chain-pre/forward/10-connstats.nft` and `/usr/share/nftables.d/chain-pre/output/10-connstats.nft`, are shipped as symlinks to `/tmp/connstats/nft/forward.nft` and `/tmp/connstats/nft/output.nft`. fw4 includes `chain-pre` files before the established-accept rule and skips dangling links (it checks with `fs.access`), so the rules exist only while the service runs.
- The init script writes the two files (`meta nfproto ipv4 udp sport 53 log group <nflog_group> snaplen 512`) and runs `/etc/init.d/firewall reload` when they are new or changed; on stop it deletes them and reloads again. The package-owned links themselves are never removed.
- The output chain catches replies of dnsmasq, the forward chain catches replies for clients that use an outside resolver. UDP only.
- The daemon reads the NFLOG group over a plain `AF_NETLINK/NETLINK_NETFILTER` socket (about 100 lines in `nflog.c`) rather than libnetfilter-log, which would add roughly 20 KB and two dependencies for nothing. Only DNS replies ever reach userspace.
- `dnsparse.c` parses the reply with `dn_expand()` from libc. Every A/AAAA record whose owner name leads back to the first question name through the CNAME records is mapped to that question name. Unrelated records are ignored.
- The mapping is kept per client and globally, each bounded to 4096 entries (LRU) with a 24 h maximum age regardless of TTL. It is saved and restored across daemon restarts, see "Name map persistence". A destination is labelled by the priority in "Label priority"; when none of those names applies, with the name of the device's most recently seen row that already lists that IP among its remote IPs, else the IP. The third step matters because the rows outlive the map: after a restart (the map is empty, the rows are loaded) or once an entry has aged out, a flow that is still open would otherwise be counted under its bare address next to its own named row.
- A label is fixed when the row is created, so a flow that was already open when the daemon started, or that was opened from the device's own DNS cache, first appears as a bare IP. Such rows are renamed later, see "Relabelling of bare-IP destinations".

### DNS-bypass flag

Informational, per device, with a reason: a flow to port 53 of anything other than the router's own address, a flow to port 853, or a flow to port 443 of a DoH resolver address. The built-in list has twenty well-known public resolver addresses, each with a name, see "Known resolvers". `list doh_server '<IPv4>'` or `list doh_server '<IPv4> <name>'` adds addresses to it, and `option doh_builtin '0'` drops the built-in list so that only the `doh_server` entries count. An entry that is not a plain IPv4 address is ignored and logged at info level, and at most 64 entries are kept. The list is read again on reload. The flag is set once seen and cleared only by a reset.

### Label priority

The label of a destination (the first part of the row key) is, for a device and a remote IPv4 address, the first of:

1. The DNS name that device itself looked up for the address (then the global DNS map, filled from every client's answers).
2. The TLS server name (SNI) seen in a ClientHello of that device to the address (then the global SNI map), see "TLS server names".
3. The name of the well-known public resolver that owns the address, see "Known resolvers".

Else the row is labelled with the bare address, and later sweeps may name it from any of the three (and from the device's own named rows that list the address). The rule is the same when a row is created, when a DNS answer or a ClientHello arrives for a row that is still a bare address, and in the periodic sweep of "Relabelling of bare-IP destinations": a bare row is renamed or merged in the same way whichever source supplied the name. A row that already has a name is never renamed by a lower priority source. A reverse DNS (PTR) name is never a label, see "Reverse DNS hint".

Limits: the SNI map has one name per (device, address), the last one seen. For an address that serves many names without the device having looked any of them up through the router (DoH, a hardcoded resolver), a row created from an older SNI of that address can carry a name that is not the one of a later flow. A global map entry is filled by any LAN client, so a device can influence the label another device gets as a fallback; the per-device map is consulted first.

### Known resolvers

`dohlist.c` holds a table of well-known public IPv4 resolvers with a name per address: 1.1.1.1 and 1.0.0.1 (one.one.one.one), 1.1.1.2 and 1.0.0.2 (security.cloudflare-dns.com), 1.1.1.3 and 1.0.0.3 (family.cloudflare-dns.com), 8.8.8.8 and 8.8.4.4 (dns.google), 9.9.9.9 and 149.112.112.112 (dns.quad9.net), 9.9.9.10 and 149.112.112.10 (dns10.quad9.net), 9.9.9.11 and 149.112.112.11 (dns11.quad9.net), 208.67.222.222 (resolver1.opendns.com), 208.67.220.220 (resolver2.opendns.com), 94.140.14.14 and 94.140.15.15 (dns.adguard-dns.com), 223.5.5.5 and 223.6.6.6 (dns.alidns.com). These are the same addresses the DNS-bypass flag treats as DoH resolvers. A row to one of them that has no name from DNS or SNI is labelled with the resolver's name, so port 53 and 853 flows to them no longer show as bare IPs.

A `doh_server` entry may carry a name after the address, separated by blanks: `list doh_server '192.0.2.53 dns.example.com'`. The name (letters, digits, `-`, `_`, `.`, at most 63 bytes, lower cased) is the label for rows to that address and overrides a built-in name for the same address. An entry without a name works as before (DoH flag only). An invalid name is ignored and logged, and the address is kept. The table is held as 16 byte addresses (IPv4 v4-mapped) so IPv6 resolvers can be added to it later.

### TLS server names (SNI)

Many destinations never go through the router's DNS: a device that uses DoH, or one with hardcoded addresses, or a flow that was opened before the daemon had seen its DNS answer. Their TLS ClientHello names the server, so it is copied to the daemon too:

- A second nft rule in the forward drop-in only (never the output chain), written next to the DNS rule by the init script: `iifname { "br-lan" } meta nfproto ipv4 meta l4proto tcp th dport { 443, 8883 } ct original packets 3-8 @ih,0,16 0x1603 log group 54 snaplen 1600`. It copies only packets that enter from a LAN interface (the devices of the `lan_interface` networks, resolved when the service starts; if none is known yet the `iifname` match is left out and the daemon discards anything that is not LAN to WAN), go to tcp port 443 or 8883, are among the first eight packets of the connection in the original direction (SYN, ACK, then the hello; on the test router every hello was packet 3 or 4, and a few percent arrived between 6 and 10, with TCP fast open or early data) and whose payload starts with a TLS handshake record (0x16 0x03). Nothing else is captured: no later data, no responses, no UDP. A segment is copied whole (snaplen 1600) because a ClientHello with post-quantum key shares is about 1.8 KB and spans two segments.
- `sni` (default `1`) switches the capture off, `sni_group` (default `54`, must differ from `nflog_group`) is its NFLOG group. They are UCI options only, not in the LuCI form. The rule is removed from the firewall when `sni` is `0`.
- `tls.c` is a minimal ClientHello parser adapted from sniproxy, see "Credit". It checks every length against the bytes that are there (the input is whatever a LAN client sent), accepts only host names made of letters, digits, `-`, `_` and `.`, lower cases them, drops a trailing dot, and rejects names that are only digits and dots (an IP literal is not a server name).
- `sni.c` reassembles at most two TCP segments per flow: a hello that is cut by the end of the segment is kept (16 flows at a time, oldest dropped first, a copy of at most 2 KB each, so at most 32 KB) until the next segment in sequence arrives, or for 2 s. The stream key is a 5-tuple of 16 byte addresses and the segment handling does not look at the IP version; only the IPv4 packet front end is written.
- A name found goes into the SNI maps (per client and global, 4096 entries each, 24 h, as the DNS maps), and a row of that device that is still a bare address is renamed at once.

What it does not see: Encrypted Client Hello (the outer name, often a shared front such as `cloudflare-ech.com`, is what is visible and what is used when nothing with higher priority names the address), QUIC and HTTP/3 (UDP), connections to other ports, a hello split over more than two segments or over several TLS records, fragmented IP packets, IPv6 (stage A of IPv6 support does not change this), and flows whose hello was exchanged before the rule existed. A flow offloaded by the firewall is not seen either.

### Reverse DNS hint

For destinations that are still a bare address after all of the above, the daemon asks the router's own resolver (127.0.0.1:53, so dnsmasq and what it forwards to) for the PTR record:

- A non-blocking UDP socket on uloop, one query per second at most, at most 500 per 24 hours, at most four in flight, three seconds timeout. A bare row found by the periodic sweep is queued; nothing waits on the answer.
- Answers are cached per address: a positive answer for its TTL clamped to 300 s .. 24 h, "no name" (NXDOMAIN, no record) for an hour, a timeout or server failure for ten minutes. 512 entries; a full cache evicts the answer that goes stale first, and requests not answered yet are never evicted. A PTR name is cut at 120 bytes and dropped unless it consists of letters, digits, `-`, `_` and `.`.
- It is a hint: the name is unverified (whoever controls the reverse zone of an address can claim anything there) and is a separate field. It is never the label and never a merge key. ubus `top` rows whose label is a bare address carry `ptr` when it is known, and the LuCI device page shows it as a small muted line under the address with the tooltip "reverse DNS (not verified)".
- Privacy: the query for a public address goes to whatever dnsmasq forwards to, as any reverse lookup would. `option ptr '0'` switches the feature off (UCI only).
- ubus `status` reports `ptr_entries`, `ptr_queries`, `ptr_answers`, `ptr_names`, `ptr_timeouts` and `ptr_budget_left`. The reverse name is built in one function (`rev_name` in `ptr.c`, and its inverse next to it) so that `ip6.arpa` can be added with IPv6 support.

### Name map persistence

The per-client and global DNS maps and the SNI maps are saved to `/tmp/connstats/dnsmap` every `save_interval` and on stop, and loaded at start. Each line is `<kind> <client> <address, 32 hex digits> <expiry> <name>`, oldest first, with an absolute unix expiry time (the entry's last refresh plus the 24 h maximum age; the monotonic clock the maps use restarts with the system, so it cannot be saved). At load, entries that have expired are dropped, an expiry further away than 24 h is cut to 24 h, and a line that does not parse is skipped. At most 2048 entries per table (the most recent) are written, so the file is at most 8192 lines, about 600 KB in the worst case, normally far less; it is written to a temporary file and renamed, mode 0600. A missing file or one with another header is an empty map. The PTR cache is not saved. After a restart a flow that was opened from a name looked up before it is labelled from the loaded map instead of showing a bare address. The file is in `/tmp`, so it does not survive a reboot (where the maps would be stale anyway); `persist_path` does not apply to it.

### Aggregation and bounds

Per device: a table keyed by (label, protocol, remote port) with conns, bytes out/in, first/last seen and up to four remote IPs seen under that label, IPv4 and IPv6 together (for a later blocking package; they are in the ubus output). Because the key is the label, CDN address rotation does not inflate the table. A device also has totals and a small per-(protocol, port) summary table (at most 256 entries).

`max_devices` (256) and `max_dest_per_device` (512) bound the tables. When a table is full the victim is the entry with the fewest bytes among the oldest quarter by last-seen, so new destinations never overwrite arbitrary or busy ones (nlbwmon's ring overwrite problem). Totals are not reduced when an entry is evicted.

### Device identity and selection

Some Wi-Fi extenders (repeaters in MAC-masquerading mode) rewrite the source MAC of every client behind them, so the router's neighbour table shows all of those clients on the extender's MAC. Keying devices by the ARP MAC merged eight devices into one on the router this was built for. DHCP is unaffected, because a lease carries the client's own `chaddr`.

The device key is therefore resolved per IPv4 address, in this order:

1. The MAC of the DHCP lease for the address (dnsmasq's lease file, see below; static leases are listed there while active).
2. Else the ARP MAC, but only if that MAC maps to exactly one LAN address in the current neighbour table.
3. Else the address itself (the device is then shown with its IP as key, `no_mac`), which is also what happens when there is no ARP entry at all.

When the ARP MAC differs from the identity MAC, it is kept on the device as `via_mac` (ubus `devices`, plus `via_hostname` when a lease owns that MAC, or the only lease sharing its first five bytes, which is how a multi-BSSID extender's radio MAC relates to its own lease; a via MAC that resolves to the device's own identity, such as the extender's own radio, is not recorded as a via at all) and the LuCI device list shows it as a small "via ..." note. The include/exclude selection compares the identity MAC.

Resolution runs for every flow event, so it is a hash lookup (IP to identity and via) in a table that is rebuilt only when the lease file's mtime/size changed or the neighbour table was re-dumped. The lease file is checked, and the neighbour table re-dumped, once per `refresh_interval` and on a lookup miss (at most once a second). The hostname shown is, in order: a user alias (see below), else the `name` of a static `config host` section of `/etc/config/dhcp` (matched by any of its MACs, else by its IP), else the lease's hostname for the identity MAC; a lease hostname of `*` counts as none. Below the alias this is dnsmasq's own precedence, and it names devices that set their address themselves and never hold a lease. The `host` sections are read with libuci at start and on reload, and again when the mtime/size/inode of `/etc/config/dhcp` changed, checked once per `refresh_interval`. The name reaches LuCI in the `hostname` field of ubus `devices`, so the page needs no access to the dhcp config. `name_source` says where it came from (`alias`, `static` or `lease`; absent when the device has no name), and `alias` carries the raw alias when there is one.

#### User aliases

Many IoT devices send no DHCP hostname, so a device can be named in connstats itself, one `config alias` section per device, keyed by the identity MAC (case does not matter; aliases apply to tracked and untracked devices alike):

```
config alias
	option mac '02:00:00:00:00:01'
	option name 'Living room AC'
```

The name may hold UTF-8; control characters, `"` and `\` become `_`, blanks at both ends are trimmed and it is cut to 63 bytes at a character boundary. At most 256 aliases are read, and for a MAC listed twice the last section wins. Aliases are read at start and on reload, and are looked up when ubus answers rather than stored in the device row, so a changed or removed alias takes effect at once and falls back to the static or lease name. The LuCI device list and the device page have a Rename button that writes these sections.

The lease file is chosen, in order, from the connstats option `lease_file` (UCI only, not in the LuCI form), the `leasefile` option of the first `dnsmasq` section in `/etc/config/dhcp`, and `/tmp/dhcp.leases`; empty and relative paths are skipped. It is applied at start and on reload (SIGHUP); a changed path makes the lease file be read again at once, while an unchanged path keeps the mtime/size/inode change detection. Only dnsmasq's lease file format is read: leases handed out by odhcpd (instead of dnsmasq) are not, so on such setups devices are identified by their ARP MAC or their IP only, with no hostname.

A device first seen when its address had no lease and no ARP entry is keyed by the address, and keeps that row (`no_mac`) after the address resolves to a MAC identity. Once per `refresh_interval` and right after the state is loaded, every address-keyed row is resolved again: if the address now maps to a MAC identity the row is folded into that device (counters summed, destinations and ports merged, `first_seen` the minimum, `last_seen` the maximum), or simply takes the MAC as its key when that device has no row; a row that holds nothing (no bytes, no connections) is dropped, as is one whose identity is not selected. The router's own addresses and addresses that still resolve to themselves are left alone. ubus `status` reports `folded_ghost_rows`.

Limits: a device that appeared under a MAC key and later shares that MAC with a second address (a client joins behind the same extender, no leases) switches to the address key from then on; what was counted before stays under the MAC. State saved by 0.1.0-r1 may hold one device that merged everything behind such an extender; it cannot be split, so clear it once with `ubus call connstats reset '{"mac":"<extender MAC>"}'`.

Unselected devices are dropped right after identity resolution and nothing about them is stored except their presence entry (timestamp, address, last known name) (see "Presence: when was a device last seen"). With `option mode 'exclude'` every device is tracked except the listed MACs; with `include` only the listed MACs are. A config change (procd reload trigger, SIGHUP) purges devices that became unselected.

### Presence: when was a device last seen

The daemon keeps one small map, `seen`, from device identity (the id `ident_resolve` gives: the lease or unique-ARP MAC, else the address key `no_mac`) to the unix time the device was last seen on the LAN and the address it had then. It covers every LAN device, tracked or not, and exists so that a UI can tell a device that left months ago from one that is online now.

Privacy: for a device that is not selected, this timestamp, its last address and its last known name are everything that is stored; no traffic, destination or byte count of it is ever kept. The router's own addresses are never entered, and entries for them are dropped.

Sources:

- The kernel neighbour table, dumped once per `refresh_interval` (the dump the identity resolution already does). The time comes from the entry's own `NDA_CACHEINFO` (`struct nda_cacheinfo`: `ndm_confirmed`, `ndm_used`, `ndm_updated` are ages in `USER_HZ` ticks, the kernel subtracts the entry's jiffies from now): the device was seen `now - min(ndm_confirmed, ndm_updated)` ago, the more recent of the two (an entry created by an incoming ARP request is STALE with only `updated` fresh; `ndm_used` is the router's own use of the entry and is ignored). Only REACHABLE, STALE, DELAY and PROBE entries count; FAILED, INCOMPLETE, NOARP and PERMANENT do not, nor do addresses outside the LAN subnets. Each address goes through `ident_resolve`, so devices behind a MAC-rewriting extender are filed under their own lease MAC.
- Every flow event that carries traffic, before the selection decision: the source device is seen now (a hash update).

The newer time wins. A device with a MAC identity absorbs the entry its address had while the device was address-keyed. The map holds at most 1024 entries (16 bytes each in an open addressing table of 2048 slots, 32 KB, allocated on first use and counted in `memory_estimate`); when it is full the entry seen longest ago makes room for a newer one. Entries not seen for 30 days are dropped at every `refresh_interval`.

Last known name: whenever an entry is touched and the device has a name right now (`ident_name`: user alias, then static DHCP host, then lease hostname), that name is stored with the entry; a later touch of a device that has no name keeps the last one, and a different name replaces it. A name is sanitised like an alias (control characters, `"` and `\` become `_`, UTF-8 is kept, invalid bytes become `_`, surrounding blanks are trimmed) and cut at 63 bytes on a character boundary. The slots stay 16 bytes: names are separate small allocations (`strdup`), reached through a pointer array parallel to the slots that is allocated when the first name arrives and freed with the last one, so an entry without a name costs nothing. They are freed with the entry (expiry, eviction, folding) and counted in `memory_estimate` (pointer array plus the bytes of each name). A name only exists for as long as the entry does, so a device unseen for 30 days loses it with the entry. A device whose lease expired before this feature existed has no remembered name; names fill in as devices are touched while they still have one.

Folding address-keyed touches: a device that is identified only by its address (`no_mac`) is, when a MAC entry's last address is the same address, taken to be that MAC device, and the touch updates the MAC entry (time if newer, address, name) instead of creating or updating an address-keyed one. This is an assumption, not a proof: a device behind a MAC-rewriting extender is identified by its lease MAC only while the lease exists, and afterwards the neighbour table shows the extender's MAC, so the same device would otherwise become a second, address-keyed entry. An address that answers without a lease where a MAC device last was is in practice that device; a different new device would get a lease and a MAC identity of its own. If two MAC entries last held the address the newer one takes it. When the MAC device later shows another address, the old one is no longer its own and an address-keyed touch for it makes an entry again. Address-keyed entries that already exist (loaded from a state file written by an older version, or left behind) are absorbed the same way when the MAC entry is touched with that address, when the state file is loaded in either line order, and in the sweep that runs with every expiry pass. The lookup "which MAC entry last held this address" is a scan of the table cached per address (32 entries, invalidated whenever an entry is added, removed or changes address), so an address-keyed device's flow events do not each scan it.

In the LuCI untracked table the title of a row is, in order: the user alias, the current lease or static host name, the remembered name (shown slightly muted, tooltip "Last known name"), then the address.

It is saved in the state file with the devices (`S <id> <ip> <last_seen>` lines after the device lines, same header and version as before) and restored at start. The line may carry the last known name as its remaining text: `S <id> <ip> <last_seen> <name>`, one blank after the time, the name to the end of the line (spaces and UTF-8 as they are, never a newline because the sanitising removes control characters). An older reader reads three fields with `sscanf` and ignores the rest, and a line without a name loads as before; a state file without S lines loads with an empty map. When a line is older than what the map already holds for the device, its name does not replace the newer one, so the order of the lines does not matter. The daily history files do not contain the map. A full `reset` (no `mac`) clears the traffic statistics but not this map; midnight does not either.

### IPv6

Stage A of IPv6 support covers counting, identity and storage. Destination names for IPv6 addresses (DNS AAAA answers carried over IPv6, SNI over IPv6, reverse names) come later: until then an IPv6 destination is a bare address row, labelled with the compressed text of the address (`inet_ntop`), and goes through the same relabelling as a bare IPv4 row, which can only name it from the device's own named rows that already list the address.

- Accounting is that of IPv4: conntrack NEW and DESTROY events and the counter dump, original direction is out, reply direction is in, same flowset logic (the conntrack id is the key, it does not depend on the address family), same rules for the router's own flows and for DNS bypass (port 53 to an address that is not one of the router's, port 853). The DoH flag only knows IPv4 resolvers for now.
- A flow is LAN-sourced when its original source address is a neighbour in the kernel IPv6 neighbour table on one of the LAN interfaces (the `l3_device` of the `lan_interface` networks, resolved at start and every refresh), in a state that shows it is there (not FAILED, INCOMPLETE or NOARP). The prefix says nothing: with RA, DHCPv6 and NDP in relay mode the LAN hosts use addresses out of the WAN's /64, so LAN and WAN share a prefix. Link-local (fe80::/10), multicast and unspecified sources are never LAN. The router's own addresses (every address of every interface, read with `getifaddrs` once per refresh) are never counted, as a source or a destination. On a miss the neighbour table is dumped again, at most once a second, like the IPv4 miss. The neighbour cache holds only LAN-interface entries, in a table sized by the last dump (64 slots minimum, 4096 at most, 32 bytes per slot).
- Identity of an IPv6 source, by the MAC of its neighbour entry. (a) and (c): a MAC that is not a MAC-rewriting extender's, whether a lease, static host or alias MAC (a) or one only the neighbour table knows (c, the same as IPv4 does with an ARP-only MAC), is the device's MAC identity, so a device's IPv6 and IPv4 traffic land on the same row. (b) An extender MAC is one that fronts leased devices, which is the existing via MAC detection (the ARP MAC of a leased device that is not its lease MAC; remembered until the daemon restarts, so it stays one when its clients have left the lease file). For a source behind one: if the address is an EUI-64 address (`ff:fe` in the middle, universal/local bit flipped back) whose embedded MAC is a lease, static host or alias MAC, that device is the identity (shown with the extender as its `via`); otherwise the traffic goes to one bucket per extender, `ID_V6BUCKET | extender MAC`, text form `v6:<extender MAC>`, shown in ubus `devices` with `v6_bucket: true`, `name_source: "bucket"` and the hostname `IPv6 behind <extender hostname or MAC>`. Nothing is guessed.
- Selection works on the resolved identity. The extender's bucket is selected exactly when the extender's MAC is: in include mode only if it is listed, in exclude mode unless it is. A `v6:` entry in the `mac` list is ignored. The bucket is not a device, so it has no presence entry (`seen`) and no alias or static host name.
- Limits: privacy (temporary) addresses behind a MAC-rewriting extender cannot be attributed and go to the extender's bucket, the same goes for an EUI-64 address of a device without a lease, static host or alias. An IPv6 address that has left the neighbour table (a temporary address that expired) is no longer a LAN neighbour and its flows are not counted.
- ubus `devices` lists `ip6` for a tracked device (today's view only): up to four global (2000::/3) addresses that currently resolve to it through the neighbour table. `status` reports `flows6` (IPv6 flows parsed) and `neighbours6` (cached IPv6 neighbours), and `memory_estimate` includes the IPv6 neighbour cache and the wide destination rows. `top` prints addresses in text, `ips` of a row may mix both families.
- Storage. Addresses are 16 bytes (`struct cs_addr`, IPv4 as `::ffff:a.b.c.d`) where they pass through code. A destination row that has seen only IPv4 addresses keeps them as before, four `uint32_t` inline, so `struct dest` is the same 136 bytes and an IPv4-only row costs nothing more than in r13. The first IPv6 address in a row turns it wide: the inline array becomes a pointer (in the same union) to a heap array of four 16-byte addresses (64 bytes, in the row's accounting), holding all the addresses of the row, of both families, the four most recent. A row is never narrowed again; it is freed with the row. The bare-address index (device, address) uses 32 bytes per entry instead of 24. The presence map is unchanged (IPv4 address, 0 for a device seen only over IPv6).
- File formats. The state and day files keep their header (`connstats-state 1`). A `T` line lists its addresses as text after the count, IPv4 as before and IPv6 in the compressed form, and a `D` line for a bucket starts with `v6:<MAC>`. Files written by r13 and older (IPv4 only) load as they are. A daemon of r13 or older can read the new files too: a `T` line's IPv6 tokens fail its IPv4 parser and are skipped (the row loads, without them), and a `D v6:...` line is not a valid id for it, so it skips that device and its rows. Nothing else changes.

### Relabelling of bare-IP destinations

A row whose label is a bare IP address (IPv4 dotted quad, or IPv6 as `inet_ntop` prints it) means no name was known for it when the row was created. Names that arrive later are applied to those rows, today's table only (finished days in `history_dir` are never rewritten, and today's table is relabelled before it is written at midnight):

- Immediately: when a DNS answer says client C looked up name N for IPv4 address X, C's device rows labelled `X` are renamed to N. If a row (N, protocol, port) already exists it absorbs the old one: counters are summed, `first_seen` is the minimum, `last_seen` the maximum, remote IPs are united up to four. The match is found through a hash set of (device, remote IP) pairs that is filled whenever a bare-IP row is created, so an answer for an address nobody holds a bare row for costs one hash probe. Entries that went stale (row evicted, device gone) cost one failed row scan and are dropped when they outnumber the live bare rows.
- Periodic sweep: once per `refresh_interval`, after the conntrack dump (and before the midnight write), every bare-IP row is looked up in the DNS maps (the device's own first, then the global map built from every client's answers, then the device's named rows that list the address) and relabelled the same way. A bare row with no connections and no bytes, as 0.1.0-r4 and older left after a restart, only gives its addresses to the named row; its timestamps are dropped. It is a bounded pass over at most `max_devices` x `max_dest_per_device` rows, and allocates nothing when nothing matches.

ubus `status` reports `relabelled_rows`, `relabel_merged_rows` and `bare_ip_index`.

Rows labelled by an IP address still appear: for devices that never use plain DNS through the router (DNS over HTTPS or TLS, a hardcoded resolver, hardcoded addresses) there is no answer to learn a name from, and the row stays as an IP, usually with the DNS-bypass flag set.

### Persistence

State is written to `/tmp/connstats/state` every `save_interval` (300 s) and on stop, and loaded at start. `persist_path` (off by default) additionally writes the same file to flash every `persist_interval` (at least 3600 s) and on stop, and is loaded when `/tmp/connstats/state` does not exist. The format is plain text, one line per device, destination and port, and one per presence entry (with the last known name when there is one). A device line ends with its `via_mac` (`-` if none).

### ubus interface

The `connstats` object has the methods `status`, `devices`, `top`, `ports`, `reset` and `seen`. `top` rows whose label is a bare IPv4 address (IPv6 is not looked up yet) carry `ptr` (reverse DNS name, unverified) when one is known. `status` reports `sni_packets`, `sni_hellos`, `sni_names`, `sni_reassembled`, `sni_dropped`, `sni_entries` and `name_map_memory` besides the counters named elsewhere; its `memory_estimate` now includes the name maps, the SNI reassembly table and the PTR cache.

`seen` takes no arguments and returns `{ "devices": [ { "mac", "ip", "last_seen", "age", "name" } ] }` for every entry of the presence map: `mac` is the identity MAC, or the address with `no_mac: true` for an address-keyed device, `last_seen` is unix time and `age` the seconds since, at the time of the call, and `name` (only when there is one) the last known name of the device. An address-keyed touch folded into a MAC entry shows up as that MAC entry; there is nothing else to see of it. The `devices` method adds `last_present` (unix time, from the same map) to each row that has an entry; its `last_seen` keeps meaning the last time traffic was counted. `status` reports `seen_devices`.

### Daily history

Today's table lives in memory as before. At local midnight the daemon writes the finished day's tables (device totals, destinations, per-port totals) to `<history_dir>/YYYYMMDD.db.gz` (same text format as the state file, gzip through zlib, which the package now depends on) and starts an empty table. If the daemon was stopped across midnight, the loaded state file carries its day in the header and is turned into that day's history file at start. Files older than `history_days` days (today plus `history_days - 1` finished days) are deleted after each write and at start.

`history_dir` (default `/tmp/connstats/history`, so it is lost on reboot; point it at flash or a USB disk to keep it) and `history_days` (30) are plain UCI options and are deliberately not in the LuCI settings form.

`devices`, `top` and `ports` accept an optional `days` (1 = today only, N = today plus the last N-1 daily files). The files are merged at query time into a temporary table with the same per-device caps, one file at a time: counters are summed, `first_seen` is the minimum, `last_seen` the maximum, remote IPs are united up to four. Nothing runs in the background for history, and the temporary table is freed after the reply.

## Credit

The conntrack engine (`ct.c`, `neigh.c`) is derived from nlbwmon, Copyright (c) 2016-2017 Jo-Philipp Wich, ISC licence. The TLS ClientHello parser (`tls.c`, `tls.h`) is adapted from [sniproxy](https://github.com/dlundquist/sniproxy) `src/tls.c`, Copyright (c) 2011 and 2012 Dustin Lundquist, BSD 2-clause licence; the notice is kept in the file and in [LICENSE](LICENSE). The rest of connstats is under the ISC licence. See [LICENSE](LICENSE).
