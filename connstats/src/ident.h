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

/* Name for a device: the static host matching its MAC, else its address,
 * else the lease hostname (a static name wins, as in dnsmasq); NULL if none.
 * `ip` is host order, 0 if unknown. */
const char *ident_name(uint64_t id, uint32_t ip);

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
