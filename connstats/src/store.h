/* SPDX-License-Identifier: ISC */
#ifndef CS_STORE_H
#define CS_STORE_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#include "addr.h"
#include "dnsmap.h"

#define DEST_IPS	4
#define MAX_PORTS	256

#define BYP_DNS		1	/* port 53 to something other than the router */
#define BYP_DOT		2	/* port 853 (DNS over TLS) */
#define BYP_DOH		4	/* 443 to a well-known DoH resolver */
#define BYP_N		3

/* Device id: the MAC address as a 48 bit number (see ident.h for which MAC),
 * or (1ULL << 48 | ipv4) when no MAC identifies the device, or
 * (1ULL << 49 | extender MAC) for the one bucket per MAC-rewriting extender
 * that holds the IPv6 traffic that cannot be attributed to a device behind it
 * (text form "v6:<extender MAC>"). */
#define ID_IPFLAG	(1ULL << 48)
#define ID_V6BUCKET	(1ULL << 49)

/* Remote addresses seen under the label, the most recent DEST_IPS of them.
 * A row that has only seen IPv4 addresses keeps them inline, 4 bytes each
 * (`ips`, host order). The first IPv6 address turns the row `wide`: `wip` is
 * then a heap array of DEST_IPS 16-byte addresses (IPv4 v4-mapped) holding
 * all of them, freed with the row (dest_release). Read them with dest_ip(). */
struct dest {
	uint32_t hash;
	char label[LABEL_MAX];
	uint8_t proto;
	uint8_t wide;
	uint16_t port;
	uint8_t nips;
	union {
		uint32_t ips[DEST_IPS];
		struct cs_addr *wip;
	};
	uint64_t conns, bytes_out, bytes_in;
	time_t first, last;
};

/* address number k (0 <= k < e->nips) of a row */
void dest_ip(const struct dest *e, int k, struct cs_addr *out);

struct portstat {
	uint8_t proto;
	uint16_t port;
	uint64_t conns, bytes_out, bytes_in;
};

struct device {
	uint64_t id;
	uint64_t via;			/* ARP MAC when it differs from id, else 0 */
	uint32_t ip;
	bool tracked;			/* lives in today's table: bare-IP index applies */
	char hostname[64];
	uint64_t conns, bytes_out, bytes_in;
	time_t first, last;
	uint32_t bypass;
	char reason[BYP_N][40];

	struct dest *dest;
	int ndest, capdest;
	struct portstat *ports;
	int nports, capports;
};

struct table {
	struct device **devs;
	int ndev, cap;
};

/* today's table, owned by the daemon */
struct table *store_main(void);
void store_free(struct table *t);

void store_id_str(uint64_t id, char *buf, size_t len);
bool store_id_parse(const char *s, uint64_t *id);

struct device *store_find(struct table *t, uint64_t id);
struct device *store_get(struct table *t, uint64_t id, uint32_t ip, time_t now, bool *created);

/* `rip` (NULL: none) is the remote address, of either family */
void store_account_addr(struct device *d, const char *label, uint8_t proto,
                        uint16_t port, const struct cs_addr *rip, uint64_t conns,
                        uint64_t out, uint64_t in, time_t now);
/* the same for an IPv4 remote address in host order (0: none) */
void store_account(struct device *d, const char *label, uint8_t proto,
                   uint16_t port, uint32_t rip, uint64_t conns,
                   uint64_t out, uint64_t in, time_t now);
void store_bypass(struct device *d, uint32_t flag, const char *reason);

/* Destinations first seen as a bare IP address (IPv4 dotted quad or IPv6 in
 * the compressed form of inet_ntop) get their name later.
 * Immediate: a DNS answer or TLS server name says that the device `client`
 * (its id, see dnsmap.h) knows `rip` as `name`; every row of that device
 * labelled "<rip>" is renamed (merged into an existing row of that name).
 * Returns the number of rows renamed. */
int store_relabel_ip(uint64_t client, const struct cs_addr *rip, const char *name);

/* Sweep: relabel every bare-IP row of every device in `t` for which
 * lookup(device id, rip) returns a name, else the name a row of that device
 * already has for the address. */
typedef const char *(*relabel_lookup_fn)(uint64_t client, const struct cs_addr *rip, void *ctx);
int store_relabel_sweep(struct table *t, relabel_lookup_fn lookup, void *ctx);

/* called by the sweep for every address, IPv4 or IPv6, that still has no name
 * in today's table, with the id of the device whose row it is (the reverse DNS
 * lookup hooks in here) */
extern void (*store_bare_hook)(const struct cs_addr *rip, uint64_t devid);

extern unsigned long store_stat_relabelled, store_stat_merged, store_stat_folded;
size_t store_bare_index_count(void);

/* Ghost rows: a device keyed by its address (ID_IPFLAG) whose address now
 * resolves to a non-address identity. `resolve` returns that identity (0 to
 * leave the row alone, e.g. the router's own address; an ID_IPFLAG result
 * leaves it alone too) and fills *via. A row that holds nothing is dropped,
 * so is one whose identity `keep` rejects; otherwise it is folded into the
 * identity's device (counters summed, destinations and ports merged), or
 * simply takes the identity as its key when that device does not exist.
 * Returns the number of rows folded, re-keyed or dropped. */
typedef uint64_t (*fold_resolve_fn)(uint32_t ip, uint64_t *via, void *ctx);
int store_fold_ip_devices(struct table *t, fold_resolve_fn resolve,
                          bool (*keep)(uint64_t id), void *ctx);

void store_reset(struct table *t, bool all, uint64_t id);
void store_purge(struct table *t, bool (*keep)(uint64_t id));

size_t store_ndest_total(const struct table *t);
size_t store_mem(const struct table *t);

/* day is YYYYMMDD, recorded in the file header */
int store_save(const struct table *t, const char *path, const char *day);
int store_save_gz(const struct table *t, const char *path, const char *day);
/* additive: loading into a non-empty table merges (sum, min first, max last) */
int store_load(struct table *t, const char *path, char *day /* 9 bytes or NULL */);
int store_merge_gz(struct table *t, const char *path);
void store_merge_table(struct table *dst, const struct table *src);

const char *proto_name(uint8_t proto, char *buf, size_t len);

#endif
