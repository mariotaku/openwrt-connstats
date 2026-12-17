/* SPDX-License-Identifier: ISC */
#ifndef CS_DNSPARSE_H
#define CS_DNSPARSE_H

#include <stdint.h>
#include <stddef.h>

#define DNS_MAXNAME 256
#define DNS_MAXADDR 32

struct dns_addr {
	uint8_t family;		/* 4 or 6 */
	uint8_t addr[16];	/* family 4: first 4 bytes, network order */
	uint32_t ttl;
};

struct dns_result {
	char qname[DNS_MAXNAME];	/* lower case, no trailing dot */
	int n;
	struct dns_addr a[DNS_MAXADDR];
};

/*
 * Parse a DNS reply (UDP payload, no IP/UDP headers). Every A/AAAA record
 * whose owner name leads back to the (first) question name through CNAME
 * records is returned with the question name as label.
 *
 * Returns the number of addresses (>= 0), or -1 when the packet is not a
 * usable DNS response. A reply truncated in the middle of the answer section
 * yields the addresses found before the cut.
 */
int dns_parse_reply(const uint8_t *pkt, size_t len, struct dns_result *res);

#endif
