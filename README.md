# connstats

See where each device on your LAN connects to. Built for the IoT gadgets you don't trust: watch first, then decide what to cut off.

An OpenWrt package feed with two packages:

- **`connstats`**: a small C daemon. For each LAN device it records destination name, protocol/port, connection count, bytes out/in, and first/last seen. Results are on the `connstats` ubus object.
- **`luci-app-connstats`**: a read-only LuCI view under *Status → Connection Stats*, with settings under *Services → Connection Stats*.

connstats only observes; it does not block anything.

## Features

- Per-device, per-destination traffic for IPv4 and IPv6, from conntrack. The conntrack code is derived from nlbwmon.
- Destinations are named, in priority order, by:
  - the device's own DNS lookups;
  - the TLS server name (SNI);
  - a built-in list of public DNS / DoH resolvers.

  Reverse DNS is shown only as a hint.
- Flags devices that bypass the router's DNS.
- Device names come from an alias you set, a static DHCP host, or the DHCP lease. Clients behind a MAC-rewriting Wi-Fi extender are shown as "via" that extender.
- Include or exclude mode, so you can track only the devices you care about.
- Last-seen times for every device, including ones that aren't tracked.
- Daily history (gzip, default 30 days).
- Small footprint: about 2 MB RSS and well under 1% CPU on a dual Cortex-A53.

## Requirements

- OpenWrt with fw4/nftables and dnsmasq. Developed on OpenWrt 25.12.
- Conflicts with `nlbwmon`. Both zero the conntrack counters on each read, so running both would make each see only part of the traffic.
- Keep flow offloading off: offloaded flows are not counted.

## Build

Add the feed to an OpenWrt SDK or buildroot (`feeds.conf`):

```
src-link connstats /path/to/this/repo
```

```sh
./scripts/feeds update connstats
./scripts/feeds install -a -p connstats
make package/connstats/compile
make package/luci-app-connstats/compile
```

Host unit tests, built with ASan and UBSan:

```sh
make -C connstats/src test
```

## Configure

The config lives in `/etc/config/connstats`; the shipped file documents every option. The ones you'll most likely change:

```
config connstats 'main'
	option mode 'include'          # or 'exclude' (default)
	list mac '02:00:00:00:00:01'   # devices to include / exclude

config alias
	option mac '02:00:00:00:00:01'
	option name 'Living room AC'
```

Both can also be set from LuCI: the settings page, and the *Rename* / *Tracked* controls on the device list.

## ubus

```sh
ubus call connstats status
ubus call connstats devices '{"days":7}'
ubus call connstats top     '{"mac":"02:00:00:00:00:01"}'
ubus call connstats seen
```

The object also has `ports` and `reset`. See `connstats/src/ubus.c` for the arguments.

## More

The design decisions and trade-offs are in [docs/DESIGN.md](docs/DESIGN.md).

## License

ISC. The TLS ClientHello parser comes from sniproxy and is BSD-2-Clause. See [LICENSE](LICENSE).
