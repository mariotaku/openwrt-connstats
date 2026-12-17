/* SPDX-License-Identifier: ISC */
#ifndef CS_PKT_H
#define CS_PKT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "addr.h"

/*
 * Where the transport header of a captured IP packet (NFLOG payload, IPv4 or
 * IPv6, possibly cut by the snap length) is, and between which addresses.
 * Everything here is untrusted input: every offset is checked against the
 * captured bytes.
 *
 * IPv6 extension headers: hop-by-hop, routing, destination options and
 * authentication headers are skipped (at most PKT_MAX_EXT of them, each
 * length checked); a fragment header is passed only for the first fragment
 * and only if the caller asked for it (`first_frag_ok`); anything else (ESP,
 * no next header, an unknown header) ends the walk and is reported as `proto`,
 * which the caller then does not understand. A packet with a jumbo payload
 * (length 0 in the fixed header) is refused.
 * IPv4: the header length is checked, fragments other than the first are
 * refused, and the first one only if `first_frag_ok`.
 */
#define PKT_MAX_EXT	4

struct pkt_l4 {
	struct cs_addr src, dst;
	uint8_t proto;		/* 6 tcp, 17 udp, ... */
	size_t off;		/* offset of the transport header */
	size_t avail;		/* transport header and payload bytes captured */
	size_t claimed;		/* the same as the IP header says (>= avail unless cut) */
};

/* returns 1 and fills *p, or 0 for a packet that is not usable */
int pkt_parse(const uint8_t *ip, size_t len, bool first_frag_ok, struct pkt_l4 *p);

/*
 * A UDP datagram from port 53 (a DNS reply), IPv4 or IPv6, possibly the first
 * fragment of a long one: sets *dst to the receiver, *dns to the start of the
 * DNS message and *dlen to its length as far as it was captured (cut to the
 * UDP length). Returns 1, or 0 if the packet is something else.
 */
int pkt_dns_reply(const uint8_t *ip, size_t len, struct cs_addr *dst,
                  const uint8_t **dns, size_t *dlen);

static inline uint16_t
pkt_be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | p[1];
}

static inline uint32_t
pkt_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

#endif
