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

Host-side unit tests (DNS reply parser, device tables, persistence): `make -C connstats/src test`.

## Decisions

### Conntrack engine taken from nlbwmon

The conntrack code is derived from [nlbwmon](https://github.com/jow-/nlbwmon) by Jo-Philipp Wich (ISC licence, commit 29236be, the one the OpenWrt feed pins). `connstats/src/ct.c` is adapted from `nfnetlink.c` and `connstats/src/neigh.c` from `neigh.c`; both keep the original ISC copyright header. What is reused:

- libnl-tiny + libubox, no libnetfilter-conntrack.
- Subscription to the conntrack NEW and DESTROY multicast groups, handled from uloop.
- The periodic `IPCTNL_MSG_CT_GET_CTRZERO` dump, which returns the counters and zeroes them in one step, so every read is a delta.
- The convention that a NEW event counts one connection and a DESTROY event or dump only adds bytes.
- The RTM_GETNEIGH based IP to MAC lookup.

Changes: IPv4 only, a separate netlink socket for the dump (nlbwmon shares one with the events), flows are handed to a callback, and the whole neighbour table is cached with one dump per second at most instead of one dump per lookup.

### Counter semantics, and why the package conflicts with nlbwmon

`CT_GET_CTRZERO` zeroes the per-flow byte counters of the whole system when it reads them. Whoever reads last gets the bytes. Two programs doing this (connstats and nlbwmon) would each see only a part of the traffic, so the package declares `CONFLICTS:=nlbwmon`. The same holds for anything else that zeroes conntrack counters.

Per flow, the counters are those of the original direction (LAN device to remote: bytes out) and the reply direction (bytes in). Connections are counted when the NEW event arrives. Flows that already exist when the daemon starts only contribute bytes. The init script and a sysctl file (`/etc/sysctl.d/12-connstats.conf`) set `net.netfilter.nf_conntrack_acct=1`, otherwise there are no byte counters. Conntrack events must be on (`nf_conntrack_events=2`, the router default).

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
- The mapping is kept per client and globally, each bounded to 4096 entries (LRU) with a 24 h maximum age regardless of TTL. A destination is labelled with the name that device looked up for that IP, else the global mapping, else the IP.

### DNS-bypass flag

Informational, per device, with a reason: a flow to port 53 of anything other than the router's own address, a flow to port 853, or a flow to port 443 of one of ten well-known DoH resolver addresses (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 208.67.222.222, 208.67.220.220, 94.140.14.14, 94.140.15.15). The flag is set once seen and cleared only by a reset.

### Aggregation and bounds

Per device: a table keyed by (label, protocol, remote port) with conns, bytes out/in, first/last seen and up to four remote IPs seen under that label (for a later blocking package; they are in the ubus output). Because the key is the label, CDN address rotation does not inflate the table. A device also has totals and a small per-(protocol, port) summary table (at most 256 entries).

`max_devices` (256) and `max_dest_per_device` (512) bound the tables. When a table is full the victim is the entry with the fewest bytes among the oldest quarter by last-seen, so new destinations never overwrite arbitrary or busy ones (nlbwmon's ring overwrite problem). Totals are not reduced when an entry is evicted.

### Device identity and selection

The device key is the MAC from the kernel neighbour table, or the IP address if there is none. The hostname comes from `/tmp/dhcp.leases`. With `option mode 'exclude'` every device is tracked except the listed MACs; with `include` only the listed MACs are. Unselected devices are dropped right after the neighbour lookup and nothing about them is stored; a config change (procd reload trigger, SIGHUP) purges devices that became unselected.

### Persistence

State is written to `/tmp/connstats/state` every `save_interval` (300 s) and on stop, and loaded at start. `persist_path` (off by default) additionally writes the same file to flash every `persist_interval` (at least 3600 s) and on stop, and is loaded when `/tmp/connstats/state` does not exist. The format is plain text, one line per device, destination and port.

### Daily history

Today's table lives in memory as before. At local midnight the daemon writes the finished day's tables (device totals, destinations, per-port totals) to `<history_dir>/YYYYMMDD.db.gz` (same text format as the state file, gzip through zlib, which the package now depends on) and starts an empty table. If the daemon was stopped across midnight, the loaded state file carries its day in the header and is turned into that day's history file at start. Files older than `history_days` days (today plus `history_days - 1` finished days) are deleted after each write and at start.

`history_dir` (default `/tmp/connstats/history`, so it is lost on reboot; point it at flash or a USB disk to keep it) and `history_days` (30) are plain UCI options and are deliberately not in the LuCI settings form.

`devices`, `top` and `ports` accept an optional `days` (1 = today only, N = today plus the last N-1 daily files). The files are merged at query time into a temporary table with the same per-device caps, one file at a time: counters are summed, `first_seen` is the minimum, `last_seen` the maximum, remote IPs are united up to four. Nothing runs in the background for history, and the temporary table is freed after the reply.

## Credit

The conntrack engine (`ct.c`, `neigh.c`) is derived from nlbwmon, Copyright (c) 2016-2017 Jo-Philipp Wich, ISC licence. The rest of connstats is under the same licence.
