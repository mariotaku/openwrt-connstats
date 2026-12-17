/* SPDX-License-Identifier: ISC */
#include <string.h>

#include "pkt.h"

#define NH_HOPOPTS	0
#define NH_ROUTING	43
#define NH_FRAGMENT	44
#define NH_AH		51
#define NH_DSTOPTS	60

static int
parse4(const uint8_t *ip, size_t len, bool first_frag_ok, struct pkt_l4 *p, size_t *total)
{
	size_t ihl = (size_t)(ip[0] & 0xf) * 4;
	unsigned frag = ((ip[6] & 0x3f) << 8) | ip[7];	/* MF and offset */

	*total = ((size_t)ip[2] << 8) | ip[3];

	if (ihl < 20 || len < ihl || *total < ihl)
		return 0;

	if (first_frag_ok ? (frag & 0x1fff) : frag)
		return 0;

	addr_from4(&p->src, pkt_be32(ip + 12));
	addr_from4(&p->dst, pkt_be32(ip + 16));
	p->proto = ip[9];
	p->off = ihl;
	return 1;
}

static int
parse6(const uint8_t *ip, size_t len, bool first_frag_ok, struct pkt_l4 *p, size_t *total)
{
	size_t off = 40, pl = pkt_be16(ip + 4);
	uint8_t nh = ip[6];
	int n;

	if (len < 40 || !pl)
		return 0;

	*total = 40 + pl;
	addr_from6(&p->src, ip + 8);
	addr_from6(&p->dst, ip + 24);

	for (n = 0; n <= PKT_MAX_EXT; n++) {
		size_t hl;

		if (nh != NH_HOPOPTS && nh != NH_ROUTING && nh != NH_DSTOPTS &&
		    nh != NH_AH && nh != NH_FRAGMENT)
			break;

		if (n == PKT_MAX_EXT || off + 8 > len || off + 8 > *total)
			return 0;

		if (nh == NH_FRAGMENT) {
			/* offset (13 bits) and the flags in the second 16 bit word */
			if (!first_frag_ok || (pkt_be16(ip + off + 2) & 0xfff8))
				return 0;

			hl = 8;
		}
		else if (nh == NH_AH) {
			hl = ((size_t)ip[off + 1] + 2) * 4;
		}
		else {
			hl = ((size_t)ip[off + 1] + 1) * 8;
		}

		nh = ip[off];
		off += hl;

		if (off > *total)
			return 0;
	}

	p->proto = nh;
	p->off = off;
	return 1;
}

int
pkt_parse(const uint8_t *ip, size_t len, bool first_frag_ok, struct pkt_l4 *p)
{
	size_t total, cap;
	int r;

	memset(p, 0, sizeof(*p));

	if (len < 20)
		return 0;

	if ((ip[0] >> 4) == 4)
		r = parse4(ip, len, first_frag_ok, p, &total);
	else if ((ip[0] >> 4) == 6)
		r = parse6(ip, len, first_frag_ok, p, &total);
	else
		return 0;

	if (!r)
		return 0;

	cap = total < len ? total : len;
	if (p->off > cap)
		return 0;

	p->avail = cap - p->off;
	p->claimed = total - p->off;
	return 1;
}

int
pkt_dns_reply(const uint8_t *ip, size_t len, struct cs_addr *dst,
              const uint8_t **dns, size_t *dlen)
{
	struct pkt_l4 p;
	size_t ulen;

	/* a long reply's first fragment still has the beginning of the answers;
	 * the other fragments have no UDP header */
	if (!pkt_parse(ip, len, true, &p) || p.proto != 17 || p.avail < 8)
		return 0;

	if (pkt_be16(ip + p.off) != 53)
		return 0;

	ulen = pkt_be16(ip + p.off + 4);
	if (ulen < 8)
		return 0;

	ulen -= 8;
	if (ulen > p.avail - 8)
		ulen = p.avail - 8;	/* snaplen cut the packet */

	*dst = p.dst;
	*dns = ip + p.off + 8;
	*dlen = ulen;
	return 1;
}
