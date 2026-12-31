# Settings and command line

The common settings are in the web interface under **Services → Connection Stats**. The rest are in `/etc/config/connstats`. After editing that file by hand, apply it with:

```sh
/etc/init.d/connstats reload
```

## Choosing devices

```
config connstats 'main'
	option mode 'include'
	list mac '02:00:00:00:00:01'
	list mac '02:00:00:00:00:02'
```

| Option | Default | Meaning |
|---|---|---|
| `enabled` | `1` | Turn connstats on or off |
| `mode` | `exclude` | `exclude`: track every device except those listed. `include`: track only those listed |
| `mac` | none | A device to exclude or include. Repeat it for each device |
| `lan_interface` | `lan` | The network your devices are on. Repeat it for several, such as a guest network |

## Naming devices

Use the pencil button next to a device, or add a section per device:

```
config alias
	option mac '02:00:00:00:00:01'
	option name 'Living room TV'
```

Without one, the device gets the name of its static DHCP entry, or else the name it reports itself.

## Keeping data across reboots

By default everything is kept in memory and is lost when the router reboots.

| Option | Default | Meaning |
|---|---|---|
| `persist_path` | none | File for today's statistics, for example `/etc/connstats.state` |
| `persist_interval` | `3600` | Seconds between writes to that file, at least 3600 |
| `history_dir` | `/tmp/connstats/history` | Folder for the finished days, one file per day |
| `history_days` | `30` | How many days to keep, including today |

Writing often wears out a router's built-in flash. A USB drive is the better place if you have one.

## Finding names

| Option | Default | Meaning |
|---|---|---|
| `sni` | `1` | Read the server name when a device opens an encrypted (TLS) connection |
| `ptr` | `1` | Look up the reverse DNS name of addresses that have no other name. It is shown only as a hint, because anyone can put any name there |
| `doh_server` | none | An extra encrypted DNS server to recognise, with an optional name: `192.0.2.53 dns.example.com`. Repeat it for several |
| `doh_builtin` | `1` | Recognise the well-known public DNS servers |

## Advanced

These rarely need changing.

| Option | Default | Meaning |
|---|---|---|
| `refresh_interval` | `30` | Seconds between reading the traffic counters |
| `save_interval` | `300` | Seconds between saves to memory (`/tmp/connstats`) |
| `max_devices` | `256` | Most devices to track |
| `max_dest_per_device` | `512` | Most destinations to keep per device |
| `nflog_group`, `sni_group` | `53`, `54` | Netfilter log groups used internally. Change them only if another program uses the same numbers |
| `lease_file` | from the DHCP settings | Where to read DHCP leases |

## Command line

The same data is available over `ubus`:

```sh
ubus call connstats devices '{"days":7}'
ubus call connstats top '{"mac":"02:00:00:00:00:01","days":7}'
ubus call connstats ports '{"mac":"02:00:00:00:00:01"}'
ubus call connstats seen
ubus call connstats status
```

| Command | Shows |
|---|---|
| `devices` | Tracked devices and their totals |
| `top` | Where one device connects to. `"by":"conns"` sorts by connections instead of traffic, and `"limit"` sets how many rows you get (20 if left out) |
| `ports` | One device's traffic by port |
| `seen` | When each device was last online, tracked or not |
| `status` | Internal counters, for troubleshooting |

`days` counts back from today, and `1` means today only.

To clear today's statistics, for one device or for all of them:

```sh
ubus call connstats reset '{"mac":"02:00:00:00:00:01"}'
ubus call connstats reset
```
