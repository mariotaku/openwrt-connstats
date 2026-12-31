# Building and development

This repository is an OpenWrt package feed with two packages:

- `connstats`: the daemon, written in C.
- `luci-app-connstats`: the web interface.

## Build the packages

You need an [OpenWrt SDK](https://openwrt.org/docs/guide-developer/toolchain/using_the_sdk) for your router's exact OpenWrt version and target. In the SDK, add this repository to `feeds.conf` (copy `feeds.conf.default` if there is no such file):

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

The packages end up in `bin/packages/<arch>/connstats/`.

## Install them

Copy both packages to the router, then run this there:

```sh
apk add --allow-untrusted ./connstats-*.apk ./luci-app-connstats-*.apk
```

If the menu entry doesn't show up, log out of the web interface and back in.

## Make a release

Build from a fresh clone placed inside the SDK as `feeds/connstats`, not through `src-link`: the packages record the path they were built from and include any stray files in the source folders. Then tag the commit and attach the packages to a GitHub release under the names used in the [README](../README.md#install), without the version, so the steps there stay correct.

## Run the tests

The unit tests run on your computer, without the SDK. They need GCC and zlib:

```sh
make -C connstats/src test
```

They are built with AddressSanitizer and UBSan.

## Find your way around

```
connstats/              daemon package
  files/                init script, default config, sysctl
  src/                  C source and unit tests (test_*.c)
luci-app-connstats/     web interface: pages, menu, permissions
docs/                   documentation
```

[DESIGN.md](DESIGN.md) records how it works and why it was built that way. The target is a small router, so changes should keep memory, flash and CPU use low.

In tests, docs and bug reports, please use made-up addresses: MACs starting with `02:00:00`, IPs from `192.0.2.0/24` or `2001:db8::/32`, and names under `example.com`.
