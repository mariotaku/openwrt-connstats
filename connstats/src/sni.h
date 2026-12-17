/* SPDX-License-Identifier: ISC */
#ifndef CS_SNI_H
#define CS_SNI_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

#include "tls.h"

#define SNI_SLOTS	16	/* flows being reassembled at once */
#define SNI_TIMEOUT	2	/* seconds to wait for the second segment */

/* A TCP stream, client to server. Addresses are 16 bytes: IPv4 is stored
 * v4-mapped (::ffff:a.b.c.d), so IPv6 needs only a second packet parser. */
struct sni_key {
	uint8_t src[16], dst[16];
	uint16_t sport, dport;
};

struct sni_hit {
	struct sni_key key;
	uint32_t client, server;	/* IPv4, host order (0 for other families) */
	char name[TLS_SNI_MAX + 1];
};

/* The IP-version independent part: one TCP segment's payload of stream `k`
 * (sequence number `seq` of its first byte). sni_packet() is the IPv4
 * front end. Same return value. */
int sni_segment(const struct sni_key *k, uint32_t seq, const uint8_t *pl, size_t plen,
                time_t now, struct sni_hit *hit);

/*
 * Feed one captured IPv4 packet (header included, possibly cut by the snap
 * length). Looks for a TLS ClientHello at the start of the client's stream and
 * reassembles at most two TCP segments of it per flow. Returns 1 and fills
 * *hit when a server name was found, else 0. `now` is any seconds clock.
 */
int sni_packet(const uint8_t *ip, size_t len, time_t now, struct sni_hit *hit);

/* drop half-assembled flows older than SNI_TIMEOUT */
void sni_gc(time_t now);

size_t sni_mem(void);
void sni_clear(void);

/* counters for tests and status */
extern unsigned long sni_stat_hellos, sni_stat_names, sni_stat_reassembled, sni_stat_dropped;

#endif
