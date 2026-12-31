# connstats

See where each device on your LAN connects to. Made for the IoT gadgets you don't quite trust: watch first, then decide what to cut off.

This is an OpenWrt package feed with two packages:

- **`connstats`**: a small C daemon. For each LAN device it records the destination name, protocol and port, connection count, bytes out and in, and when it was first and last seen. Results are on the `connstats` ubus object.
- **`luci-app-connstats`**: the web interface, under *Status → Connection Stats* and *Services → Connection Stats* (settings).

connstats only observes. It does not block anything.

## Features

- Traffic per device and destination, for IPv4 and IPv6.
- Destination names from the device's own DNS lookups, then the TLS server name (SNI), then a list of public DNS resolvers. Reverse DNS is shown only as an unverified hint.
- Marks devices that bypass the router's DNS.
- Device names from an alias you set, a static DHCP host or the DHCP lease.
- Tells apart devices behind a Wi-Fi extender that rewrites MAC addresses.
- Track every device except some, or only the ones you list.
- Last-seen time for every device, tracked or not.
- Daily history, 30 days by default.
- Small: about 3 MB of RAM and 0.2% CPU with 11 tracked devices on a dual-core Cortex-A53.

## Requirements

- OpenWrt with fw4 (nftables) and dnsmasq. Developed and tested on 25.12 only.
- Not together with `nlbwmon`: both reset the kernel's traffic counters when they read them, so each would miss traffic.
- Flow offloading turned off. Offloaded traffic is mostly not counted.

## Build

There are no prebuilt packages yet. In an [OpenWrt SDK](https://openwrt.org/docs/guide-developer/toolchain/using_the_sdk) that matches your router, add this repository to `feeds.conf`:

```
src-link connstats /path/to/this/repo
```

Then:

```sh
./scripts/feeds update -a
./scripts/feeds install -a -p connstats
make defconfig
make package/connstats/compile
make package/luci-app-connstats/compile
```

Copy the two packages from `bin/packages/<arch>/connstats/` to the router and install them there:

```sh
apk add --allow-untrusted ./connstats-*.apk ./luci-app-connstats-*.apk
```

The unit tests run on the build machine and need only GCC and zlib:

```sh
make -C connstats/src test
```

## Configure

Use the LuCI settings page, or edit `/etc/config/connstats`. The shipped file explains every option.

```
config connstats 'main'
	option mode 'include'          # only the listed devices; 'exclude' is the default
	list mac '02:00:00:00:00:01'

config alias
	option mac '02:00:00:00:00:01'
	option name 'Living room AC'
```

## Command line

```sh
ubus call connstats status
ubus call connstats devices '{"days":7}'
ubus call connstats top '{"mac":"02:00:00:00:00:01","days":7}'
ubus call connstats ports '{"mac":"02:00:00:00:00:01"}'
ubus call connstats seen
```

`ubus call connstats reset` clears today's statistics, for one device if you pass its `mac`.

## Privacy

connstats records what people and devices on your network connect to. Only run it on a network you are responsible for, and tell the people who use it.

- Everything stays on the router, in RAM under `/tmp/connstats`, unless you set `persist_path` or `history_dir` to somewhere else.
- For a device you don't track, it keeps the last-seen time, address and name, but no traffic.
- DNS answers and TLS server names are read from every device, because one device's lookup can name another's connection. These are kept for up to 24 hours after last use, without noting which untracked device they came from.
- Reverse DNS lookups go through the router's normal resolver. Turn them off with `option ptr '0'`, and TLS name capture with `option sni '0'`.

## Limitations

- Devices that use encrypted DNS and QUIC or Encrypted Client Hello often show up as bare IP addresses.
- IPv6 traffic behind a MAC-rewriting extender can't always be matched to a device. The rest is shown as one row per extender.

How it works, and why, is in [docs/DESIGN.md](docs/DESIGN.md).

## License

[ISC](LICENSE). The conntrack code is derived from [nlbwmon](https://github.com/jow-/nlbwmon) (ISC), and the TLS parser from [sniproxy](https://github.com/dlundquist/sniproxy) (BSD-2-Clause).
