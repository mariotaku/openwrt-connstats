/* SPDX-License-Identifier: ISC
 * DNS reply parser. Name decompression is done by dn_expand() (musl/glibc). */


#include <string.h>
#include <ctype.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/nameser.h>
#include <resolv.h>

#include "dnsparse.h"

#define MAX_CNAME 16

struct cname {
	char owner[DNS_MAXNAME];
	char target[DNS_MAXNAME];
};

struct cand {
	char owner[DNS_MAXNAME];
	struct dns_addr a;
};

static int
get_name(const uint8_t *pkt, size_t len, size_t off, char *out, size_t *next)
{
	char tmp[DNS_MAXNAME];
	int n, i, o = 0;
	size_t pos = off;

	if (off >= len)
		return -1;

	n = dn_expand(pkt, pkt + len, pkt + off, tmp, sizeof(tmp));
	if (n < 0)
		return -1;

	/* dn_expand returns the number of bytes the name occupies at off */
	pos = off + n;
	if (pos > len)
		return -1;

	for (i = 0; tmp[i] && o < DNS_MAXNAME - 1; i++)
		out[o++] = tolower((unsigned char)tmp[i]);

	while (o > 0 && out[o - 1] == '.')
		o--;

	out[o] = 0;
	*next = pos;

	return 0;
}

static uint16_t
rd16(const uint8_t *p)
{
	return (p[0] << 8) | p[1];
}

static uint32_t
rd32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

static int
leads_to(const struct cname *cn, int ncn, const char *qname, const char *owner)
{
	char cur[DNS_MAXNAME];
	int hop, i;

	strcpy(cur, owner);

	for (hop = 0; hop <= MAX_CNAME; hop++) {
		if (!strcmp(cur, qname))
			return 1;

		for (i = 0; i < ncn; i++)
			if (!strcmp(cn[i].target, cur))
				break;

		if (i == ncn)
			return 0;

		strcpy(cur, cn[i].owner);
	}

	return 0;
}

int
dns_parse_reply(const uint8_t *pkt, size_t len, struct dns_result *res)
{
	static struct cname cn[MAX_CNAME];
	static struct cand cand[DNS_MAXADDR];
	int ncn = 0, nc = 0, i;
	unsigned int qd, an, flags;
	size_t off = 12, next;
	char name[DNS_MAXNAME];

	res->n = 0;
	res->qname[0] = 0;

	if (len < 12)
		return -1;

	flags = rd16(pkt + 2);
	qd = rd16(pkt + 4);
	an = rd16(pkt + 6);

	/* must be a response to a standard query */
	if (!(flags & 0x8000) || ((flags >> 11) & 0xf) != 0)
		return -1;

	if (qd < 1 || qd > 8)
		return -1;

	for (i = 0; i < (int)qd; i++) {
		if (get_name(pkt, len, off, name, &next))
			return -1;

		if (next + 4 > len)
			return -1;

		if (i == 0)
			strcpy(res->qname, name);

		off = next + 4;
	}

	if (!res->qname[0])
		return -1;

	for (i = 0; i < (int)an; i++) {
		unsigned int type, rdlen;
		uint32_t ttl;
		size_t rdoff;

		if (get_name(pkt, len, off, name, &next))
			break;

		if (next + 10 > len)
			break;

		type = rd16(pkt + next);
		ttl = rd32(pkt + next + 4);
		rdlen = rd16(pkt + next + 8);
		rdoff = next + 10;

		if (rdoff + rdlen > len)
			break;

		if (type == ns_t_cname && ncn < MAX_CNAME) {
			size_t dummy;

			if (get_name(pkt, len, rdoff, cn[ncn].target, &dummy))
				break;

			strcpy(cn[ncn].owner, name);
			ncn++;
		}
		else if ((type == ns_t_a && rdlen == 4) ||
		         (type == ns_t_aaaa && rdlen == 16)) {
			if (nc < DNS_MAXADDR) {
				memset(&cand[nc].a, 0, sizeof(cand[nc].a));
				cand[nc].a.family = (type == ns_t_a) ? 4 : 6;
				cand[nc].a.ttl = ttl;
				memcpy(cand[nc].a.addr, pkt + rdoff, rdlen);
				strcpy(cand[nc].owner, name);
				nc++;
			}
		}

		off = rdoff + rdlen;
	}

	for (i = 0; i < nc; i++)
		if (leads_to(cn, ncn, res->qname, cand[i].owner))
			res->a[res->n++] = cand[i].a;

	return res->n;
}

int
dns_parse_ptr(const uint8_t *pkt, size_t len, struct dns_ptr_result *res)
{
	static struct cname cn[MAX_CNAME];
	int ncn = 0, i, found = 0;
	unsigned int an, flags;
	size_t off = 12, next;
	char name[DNS_MAXNAME];
	int nptr = 0;
	static struct {
		char owner[DNS_MAXNAME], target[DNS_MAXNAME];
		uint32_t ttl;
	} ptrs[4];

	res->qname[0] = 0;
	res->name[0] = 0;
	res->rcode = 0;
	res->ttl = 0;

	if (len < 12)
		return -1;

	flags = rd16(pkt + 2);
	an = rd16(pkt + 6);

	if (!(flags & 0x8000) || ((flags >> 11) & 0xf) != 0)
		return -1;

	if (rd16(pkt + 4) != 1)
		return -1;

	res->rcode = flags & 0xf;

	if (get_name(pkt, len, off, res->qname, &next) || next + 4 > len || !res->qname[0])
		return -1;

	off = next + 4;

	for (i = 0; i < (int)an; i++) {
		unsigned int type, rdlen;
		uint32_t ttl;
		size_t rdoff;

		if (get_name(pkt, len, off, name, &next))
			break;

		if (next + 10 > len)
			break;

		type = rd16(pkt + next);
		ttl = rd32(pkt + next + 4);
		rdlen = rd16(pkt + next + 8);
		rdoff = next + 10;

		if (rdoff + rdlen > len)
			break;

		if (type == ns_t_cname && ncn < MAX_CNAME) {
			size_t dummy;

			if (get_name(pkt, len, rdoff, cn[ncn].target, &dummy))
				break;

			strcpy(cn[ncn].owner, name);
			ncn++;
		}
		else if (type == ns_t_ptr && nptr < 4) {
			size_t dummy;

			if (get_name(pkt, len, rdoff, ptrs[nptr].target, &dummy))
				break;

			strcpy(ptrs[nptr].owner, name);
			ptrs[nptr].ttl = ttl;
			nptr++;
		}

		off = rdoff + rdlen;
	}

	for (i = 0; i < nptr && !found; i++) {
		if (ptrs[i].target[0] && leads_to(cn, ncn, res->qname, ptrs[i].owner)) {
			strcpy(res->name, ptrs[i].target);
			res->ttl = ptrs[i].ttl;
			found = 1;
		}
	}

	return found;
}
