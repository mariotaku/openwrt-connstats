# connstats

**See what the gadgets in your home are talking to.**

Your TV, robot vacuum and baby camera all connect to the internet on their own. connstats runs on your OpenWrt router and shows you where each one connects, how often, and how much it sends.

![List of devices with how much each one has sent and received](docs/images/devices.png)

Pick a device to see every place it connects to:

![Places one camera connects to, with names, connection counts and traffic](docs/images/device.png)

## What it does

- **Shows names, not just numbers.** You see `updates.example.com` instead of an IP address whenever the name can be found out.
- **Watches only what you want.** Track everything at home, or only the gadgets you pick.
- **Lets you name your devices.** "Living room TV" is easier to spot than a MAC address.
- **Points out devices that avoid your router's DNS**, and so get around DNS-based ad blockers and filters.
- **Remembers when each device was last online.**
- **Keeps a daily history** for 30 days. It is lost when the router restarts, unless you choose a permanent place for it.

connstats only watches. It doesn't block anything, and it can't see what is inside encrypted connections.

## What you need

- A router running OpenWrt with its standard firewall and DNS server. It has only been tested on OpenWrt 25.12.
- About 3 MB of free memory.
- **Flow offloading turned off** (*Network → Firewall*). With it on, most traffic goes uncounted.
- `nlbwmon` not installed. The two can't run together.

## Install

Ready-made packages are for OpenWrt 25.12 on routers with an `aarch64_cortex-a53` processor. To check yours, run `cat /etc/apk/arch` on the router. For anything else, [build them yourself](docs/BUILDING.md).

1. Download both `.apk` files from the [latest release](https://github.com/mariotaku/openwrt-connstats/releases/latest).
2. Copy them to the router (use your router's address):

   ```sh
   scp -O connstats_aarch64_cortex-a53.apk luci-app-connstats.apk root@192.168.1.1:/tmp/
   ```

3. Log in to the router with `ssh`, then install them:

   ```sh
   apk update
   apk add --allow-untrusted /tmp/connstats_aarch64_cortex-a53.apk /tmp/luci-app-connstats.apk
   ```

`--allow-untrusted` is needed because the packages aren't signed with a key your router knows. To update later, repeat the same steps and then run `/etc/init.d/connstats restart`. Your settings are kept.

After installing, open your router's web page and go to **Status → Connection Stats**. To choose which devices to track, go to **Services → Connection Stats**.

## Privacy

connstats shows what the people and devices on your network connect to. Use it only on a network you are responsible for, and tell the people who share it.

- Your data stays on the router. There is no account and no cloud service.
- To find names for unknown addresses, the router looks them up through its usual DNS server. You can [turn this off](docs/CONFIGURATION.md#finding-names).
- For devices you don't track, connstats keeps only their name, address and when they were last online. It also learns website names from their lookups, without noting which device asked.

## Good to know

- Some places still show up as plain IP addresses. Phones do this the most, because they often hide their lookups.
- Some Wi-Fi extenders hide the devices behind them. connstats can usually still tell them apart, but not always for IPv6.

## More

- [Settings and command line](docs/CONFIGURATION.md)
- [Building and development](docs/BUILDING.md)
- [How it works, and why](docs/DESIGN.md)

## License

[ISC](LICENSE). Parts come from [nlbwmon](https://github.com/jow-/nlbwmon) (ISC) and [sniproxy](https://github.com/dlundquist/sniproxy) (BSD-2-Clause).
