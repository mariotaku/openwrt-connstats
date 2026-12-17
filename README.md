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

Host-side unit tests (DNS reply parser, device tables, persistence, relabelling, and device identity): `make -C connstats/src test`.

## Decisions

### Conntrack engine taken from nlbwmon

The conntrack code is derived from [nlbwmon](https://github.com/jow-/nlbwmon) by Jo-Philipp Wich (ISC licence, commit 29236be, the one the OpenWrt feed pins). `connstats/src/ct.c` is adapted from `nfnetlink.c` and `connstats/src/neigh.c` from `neigh.c`; both keep the original ISC copyright header. What is reused:

- libnl-tiny + libubox, no libnetfilter-conntrack.
- Subscription to the conntrack NEW and DESTROY multicast groups, handled from uloop.
- The periodic `IPCTNL_MSG_CT_GET_CTRZERO` dump, which returns the counters and zeroes them in one step, so every read is a delta.
- The convention that a NEW event counts one connection and a DESTROY event or dump only adds bytes. A DESTROY or dump that adds no bytes (an idle flow, or a flow in TIME_WAIT whose bytes an earlier dump already took) is ignored: it creates no device or row and does not move `last_seen`, which is therefore the last time something was counted.
- The RTM_GETNEIGH based IP to MAC lookup.

Changes: IPv4 only, a separate netlink socket for the dump (nlbwmon shares one with the events), flows are handed to a callback, and the whole neighbour table is cached with one dump per second at most instead of one dump per lookup. The 1 MiB receive buffer for the event socket is requested within `net.core.rmem_max` first and then raised with `SO_RCVBUFFORCE` (the daemon runs as root); if that fails the clamp is logged at info level.

### Counter semantics, and why the package conflicts with nlbwmon

`CT_GET_CTRZERO` zeroes the per-flow byte counters of the whole system when it reads them. Whoever reads last gets the bytes. Two programs doing this (connstats and nlbwmon) would each see only a part of the traffic, so the package declares `CONFLICTS:=nlbwmon`. The same holds for anything else that zeroes conntrack counters.

Per flow, the counters are those of the original direction (LAN device to remote: bytes out) and the reply direction (bytes in). A connection is counted once per flow:

- On its NEW event, normally.
- Otherwise on the first counter dump (or DESTROY) that carries bytes for it: a flow that was open before the daemon started, whose NEW event was lost to a netlink buffer overflow, or that was still open when the table was reset (midnight, `reset`), would otherwise show bytes with 0 connections. The flow is remembered, so later dumps do not count it again, and a flow that had a NEW event is already remembered and is never counted twice.
- Exception: on the first dump after a start that loaded saved state, the flows found are remembered but not counted, since they were counted before the restart. A start with no state (or only an earlier day's, which becomes history) counts them.

The memory is `flowset.c`: the 32 bit conntrack id (`CTA_ID`) of each remembered flow in an open addressing table, 5 bytes per slot at most 3/4 full, so about 1 KB per 150 flows (a few KB on a home network) and never more than 80 KB (8192 flows, `flows_remembered` in ubus `status`). Ids leave the set on DESTROY, and a successful complete dump forgets the ids it did not list (a lost DESTROY). When the set is full a dumped flow that is not in it is not counted, rather than counted again at every dump. A zero-byte dump of an unknown flow is not counted until it has bytes, so idle leftovers create no rows. Flows of unselected devices are remembered too, so a device selected later has its open flows counted once. The set is cleared on a full reset and at midnight, so a flow that lives across midnight counts once in each day it carries bytes. The init script and a sysctl file (`/etc/sysctl.d/12-connstats.conf`) set `net.netfilter.nf_conntrack_acct=1`, otherwise there are no byte counters. Conntrack events must be on (`nf_conntrack_events=2`, the router default).

The router's own traffic is not counted: only flows whose source is a LAN address of another device (not one of the router's own addresses) are recorded, and an address-keyed row of the router left by older saved state is discarded at start and at the next refresh.

Only outbound flows count: the original source must be in a LAN subnet and the original destination must not be LAN, private (10/8, 172.16/12, 192.168/16), loopback, link-local, multicast, broadcast or reserved. Flows started from outside (port forwards) are ignored.

### Flow offloading caveat

If software or hardware flow offloading is turned on in the firewall, offloaded flows bypass the conntrack accounting: their bytes are not counted accurately (they are mostly missing after the first packets). This setup has offloading off; keep it off if the numbers matter.

### Destination names from DNS replies via NFLOG

Conntrack only knows IP addresses. To label destinations with the name the client asked for, DNS replies are copied to userspace:

- Two fw4 drop-ins, `/usr/share/nftables.d/chain-pre/forward/10-connstats.nft` and `/usr/share/nftables.d/chain-pre/output/10-connstats.nft`, are shipped as symlinks to `/tmp/connstats/nft/forward.nft` and `/tmp/connstats/nft/output.nft`. fw4 includes `chain-pre` files before the established-accept rule and skips dangling links (it checks with `fs.access`), so the rules exist only while the service runs.
- The init script writes the two files (`meta nfproto ipv4 udp sport 53 log group <nflog_group> snaplen 512`) and runs `/etc/init.d/firewall reload` when they are new or changed; on stop it deletes them and reloads again. The package-owned links themselves are never removed.
- The output chain catches replies of dnsmasq, the forward chain catches replies for clients that use an outside resolver. UDP only.
- The daemon reads the NFLOG group over a plain `AF_NETLINK/NETLINK_NETFILTER` socket (about 100 lines in `nflog.c`) rather than libnetfilter-log, which would add roughly 20 KB and two dependencies for nothing. Only DNS replies ever reach userspace.
- `dnsparse.c` parses the reply with `dn_expand()` from libc. Every A/AAAA record whose owner name leads back to the first question name through the CNAME records is mapped to that question name. Unrelated records are ignored.
- The mapping is kept per client and globally, each bounded to 4096 entries (LRU) with a 24 h maximum age regardless of TTL. It is held in memory only. A destination is labelled with the name that device looked up for that IP, else the global mapping, else the name of the device's most recently seen row that already lists that IP among its remote IPs, else the IP. The third step matters because the rows outlive the map: after a restart (the map is empty, the rows are loaded) or once an entry has aged out, a flow that is still open would otherwise be counted under its bare address next to its own named row.
- A label is fixed when the row is created, so a flow that was already open when the daemon started, or that was opened from the device's own DNS cache, first appears as a bare IP. Such rows are renamed later, see "Relabelling of bare-IP destinations".

### DNS-bypass flag

Informational, per device, with a reason: a flow to port 53 of anything other than the router's own address, a flow to port 853, or a flow to port 443 of a DoH resolver address. The built-in list has ten well-known ones (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 208.67.222.222, 208.67.220.220, 94.140.14.14, 94.140.15.15). `list doh_server '<IPv4>'` adds addresses to it, and `option doh_builtin '0'` drops the built-in list so that only the `doh_server` entries count. An entry that is not a plain IPv4 address is ignored and logged at info level, and at most 64 entries are kept. The list is read again on reload. The flag is set once seen and cleared only by a reset.

### Aggregation and bounds

Per device: a table keyed by (label, protocol, remote port) with conns, bytes out/in, first/last seen and up to four remote IPs seen under that label (for a later blocking package; they are in the ubus output). Because the key is the label, CDN address rotation does not inflate the table. A device also has totals and a small per-(protocol, port) summary table (at most 256 entries).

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

### Relabelling of bare-IP destinations

A row whose label is a bare IP address means no name was known for it when the row was created. Names that arrive later are applied to those rows, today's table only (finished days in `history_dir` are never rewritten, and today's table is relabelled before it is written at midnight):

- Immediately: when a DNS answer says client C looked up name N for IPv4 address X, C's device rows labelled `X` are renamed to N. If a row (N, protocol, port) already exists it absorbs the old one: counters are summed, `first_seen` is the minimum, `last_seen` the maximum, remote IPs are united up to four. The match is found through a hash set of (device, remote IP) pairs that is filled whenever a bare-IP row is created, so an answer for an address nobody holds a bare row for costs one hash probe. Entries that went stale (row evicted, device gone) cost one failed row scan and are dropped when they outnumber the live bare rows.
- Periodic sweep: once per `refresh_interval`, after the conntrack dump (and before the midnight write), every bare-IP row is looked up in the DNS maps (the device's own first, then the global map built from every client's answers, then the device's named rows that list the address) and relabelled the same way. A bare row with no connections and no bytes, as 0.1.0-r4 and older left after a restart, only gives its addresses to the named row; its timestamps are dropped. It is a bounded pass over at most `max_devices` x `max_dest_per_device` rows, and allocates nothing when nothing matches.

ubus `status` reports `relabelled_rows`, `relabel_merged_rows` and `bare_ip_index`.

Rows labelled by an IP address still appear: for devices that never use plain DNS through the router (DNS over HTTPS or TLS, a hardcoded resolver, hardcoded addresses) there is no answer to learn a name from, and the row stays as an IP, usually with the DNS-bypass flag set.

### Persistence

State is written to `/tmp/connstats/state` every `save_interval` (300 s) and on stop, and loaded at start. `persist_path` (off by default) additionally writes the same file to flash every `persist_interval` (at least 3600 s) and on stop, and is loaded when `/tmp/connstats/state` does not exist. The format is plain text, one line per device, destination and port, and one per presence entry (with the last known name when there is one). A device line ends with its `via_mac` (`-` if none).

### ubus interface

The `connstats` object has the methods `status`, `devices`, `top`, `ports`, `reset` and `seen`.

`seen` takes no arguments and returns `{ "devices": [ { "mac", "ip", "last_seen", "age", "name" } ] }` for every entry of the presence map: `mac` is the identity MAC, or the address with `no_mac: true` for an address-keyed device, `last_seen` is unix time and `age` the seconds since, at the time of the call, and `name` (only when there is one) the last known name of the device. An address-keyed touch folded into a MAC entry shows up as that MAC entry; there is nothing else to see of it. The `devices` method adds `last_present` (unix time, from the same map) to each row that has an entry; its `last_seen` keeps meaning the last time traffic was counted. `status` reports `seen_devices`.

### Daily history

Today's table lives in memory as before. At local midnight the daemon writes the finished day's tables (device totals, destinations, per-port totals) to `<history_dir>/YYYYMMDD.db.gz` (same text format as the state file, gzip through zlib, which the package now depends on) and starts an empty table. If the daemon was stopped across midnight, the loaded state file carries its day in the header and is turned into that day's history file at start. Files older than `history_days` days (today plus `history_days - 1` finished days) are deleted after each write and at start.

`history_dir` (default `/tmp/connstats/history`, so it is lost on reboot; point it at flash or a USB disk to keep it) and `history_days` (30) are plain UCI options and are deliberately not in the LuCI settings form.

`devices`, `top` and `ports` accept an optional `days` (1 = today only, N = today plus the last N-1 daily files). The files are merged at query time into a temporary table with the same per-device caps, one file at a time: counters are summed, `first_seen` is the minimum, `last_seen` the maximum, remote IPs are united up to four. Nothing runs in the background for history, and the temporary table is freed after the reply.

## Credit

The conntrack engine (`ct.c`, `neigh.c`) is derived from nlbwmon, Copyright (c) 2016-2017 Jo-Philipp Wich, ISC licence. The rest of connstats is under the same licence. See [LICENSE](LICENSE).
