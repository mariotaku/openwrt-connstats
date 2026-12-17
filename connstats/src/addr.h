/* SPDX-License-Identifier: ISC */
#ifndef CS_ADDR_H
#define CS_ADDR_H

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <arpa/inet.h>

/*
 * An IP address of either family in 16 bytes: an IPv6 address as it is, an
 * IPv4 address as ::ffff:a.b.c.d (the form the kernel and inet_ntop know as
 * "v4-mapped"). Such an address never appears on the wire as an IPv6 one, so
 * the two cannot be confused. Only used on the way in and out of the tables:
 * where a row holds IPv4 addresses alone (see struct dest) they stay 4 bytes.
 */
struct cs_addr {
	uint8_t b[16];
};

static inline void
addr_from4(struct cs_addr *a, uint32_t host)
{
	memset(a->b, 0, 10);
	a->b[10] = a->b[11] = 0xff;
	a->b[12] = host >> 24;
	a->b[13] = host >> 16;
	a->b[14] = host >> 8;
	a->b[15] = host;
}

static inline void
addr_from6(struct cs_addr *a, const uint8_t b[16])
{
	memcpy(a->b, b, 16);
}

static inline bool
addr_is4(const struct cs_addr *a)
{
	static const uint8_t pre[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

	return !memcmp(a->b, pre, 12);
}

/* host order; only meaningful when addr_is4() */
static inline uint32_t
addr_v4(const struct cs_addr *a)
{
	return ((uint32_t)a->b[12] << 24) | ((uint32_t)a->b[13] << 16) |
	       ((uint32_t)a->b[14] << 8) | a->b[15];
}

static inline bool
addr_eq(const struct cs_addr *x, const struct cs_addr *y)
{
	return !memcmp(x->b, y->b, 16);
}

static inline uint32_t
addr_hash(const struct cs_addr *a)
{
	uint32_t h = 2166136261u;
	int i;

	for (i = 0; i < 16; i++) {
		h ^= a->b[i];
		h *= 16777619u;
	}

	return h ^ (h >> 15);
}

/* text form: dotted quad for IPv4, the compressed form for IPv6; `len` at
 * least INET6_ADDRSTRLEN */
static inline const char *
addr_str(const struct cs_addr *a, char *buf, size_t len)
{
	if (addr_is4(a)) {
		struct in_addr v = { .s_addr = htonl(addr_v4(a)) };

		return inet_ntop(AF_INET, &v, buf, len);
	}

	return inet_ntop(AF_INET6, a->b, buf, len);
}

static inline bool
addr_parse(const char *s, struct cs_addr *a)
{
	struct in_addr v4;

	if (inet_pton(AF_INET, s, &v4) == 1) {
		addr_from4(a, ntohl(v4.s_addr));
		return true;
	}

	return inet_pton(AF_INET6, s, a->b) == 1;
}

#endif
