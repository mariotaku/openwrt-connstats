/* SPDX-License-Identifier: ISC */
#ifndef CS_IDENT_H
#define CS_IDENT_H

#include <stdint.h>
#include <stdbool.h>

/*
 * Device identity. Some Wi-Fi extenders rewrite the source MAC of every
 * client behind them, so the neighbour table cannot be trusted alone.
 * For an IPv4 address, in order:
 *   1. the MAC of its DHCP lease (/tmp/dhcp.leases);
 *   2. else its ARP MAC, if that MAC belongs to exactly one LAN address in
 *      the neighbour table;
 *   3. else the address itself (ID_IPFLAG | ip).
 * `*via` receives the ARP MAC when it differs from the identity MAC (an
 * extender's, or the shared one in case 3), else 0.
 *
 * Resolution is a hash lookup in a table (ip -> identity) that is rebuilt
 * only when the lease file or the neighbour table changed.
 */
uint64_t ident_resolve(uint32_t ip, uint64_t *via);

/*
 * IPv6 source address (16 bytes) of a flow. Returns 0 when the address is not
 * a neighbour on a LAN interface (not a LAN device, or not known yet: the
 * neighbour table is re-dumped on a miss, at most once a second). Else, by
 * the MAC of the neighbour entry:
 *   - a MAC that is not a MAC-rewriting extender's (a lease, static host or
 *     alias MAC, or a MAC only the neighbour table knows): that MAC, so the
 *     device's IPv6 and IPv4 traffic share one row;
 *   - an extender's MAC (one seen as the ARP MAC of leased devices, see the
 *     via MAC above): if the address is an EUI-64 one whose embedded MAC is
 *     a lease, static host or alias MAC, that device (`*via` is the
 *     extender's MAC); otherwise the bucket ID_V6BUCKET | extender MAC, one
 *     per extender. Nothing is ever guessed.
 */
uint64_t ident_resolve6(const uint8_t ip[16], uint64_t *via);

/* the MAC embedded in a modified EUI-64 address, 0 if it is not one */
uint64_t ident_eui64_mac(const uint8_t ip[16]);

/* Current global (2000::/3) neighbour addresses that resolve to `id`, at
 * most `max`; returns how many. Uses the cached neighbour table only. */
int ident_ip6s(uint64_t id, uint8_t out[][16], int max);

/* Look for changes now (neighbour re-dump, lease file mtime), rebuild if any.
 * Called every refresh_interval; ident_resolve() does it on a lookup miss. */
void ident_poll(void);

/* hostname of the lease owned by this MAC id, or NULL */
const char *ident_hostname(uint64_t id);

/* Static hosts (dhcp config "host" sections). `macs` is one MAC or several
 * separated by spaces or commas (at most four are kept), `ip` is optional;
 * an entry with neither is ignored, as is one without a name. */
void ident_hosts_clear(void);
void ident_host_add(const char *name, const char *macs, const char *ip);

/* User aliases (connstats "alias" sections): `mac` is the identity MAC. The
 * name is cleaned (UTF-8 kept, control characters replaced, cut to 63 bytes
 * at a character boundary); an unparsable MAC or an empty name is ignored,
 * a later entry for the same MAC replaces the earlier one, and at most
 * CS_MAX_ALIASES are kept. */
#define CS_MAX_ALIASES 256
void ident_aliases_clear(void);
void ident_alias_add(const char *mac, const char *name);

/* the alias of this MAC id, or NULL */
const char *ident_alias(uint64_t id);

/* Name for a device: the user alias, else the static host matching its MAC,
 * else its address, else the lease hostname (a static name wins over the
 * lease, as in dnsmasq); NULL if none. `ip` is host order, 0 if unknown. */
const char *ident_name(uint64_t id, uint32_t ip);

/* same, and `*src` is "alias", "static", "lease" or NULL */
const char *ident_name_src(uint64_t id, uint32_t ip, const char **src);

/* the name without the alias (static host, else lease): what is stored in the
 * device row, so that a removed alias never leaves a stale name behind */
const char *ident_dhcp_name(uint64_t id, uint32_t ip);

/* hostname for a via MAC: the lease that owns it, else the only lease
 * sharing its first five bytes (multi-BSSID radios), else NULL */
const char *ident_via_hostname(uint64_t via);


/* Lease file location. A changed path forces a re-read; the same path keeps
 * the mtime/size/inode change detection as it was. */
void ident_set_lease_path(const char *path);

/* Precedence: the connstats lease_file option, else dnsmasq's leasefile, else
 * CS_LEASE_FILE. Empty or relative paths are skipped. Pure; returns one of
 * its arguments or the constant. */
const char *ident_pick_lease_path(const char *opt, const char *dnsmasq);

#endif
