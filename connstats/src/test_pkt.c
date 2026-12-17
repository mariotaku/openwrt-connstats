/* SPDX-License-Identifier: ISC */
/* Host test of the IP packet front end shared by the NFLOG readers: where the
 * transport header is for IPv4 and IPv6 (extension headers), DNS replies over
 * both. Test data: 2001:db8::/32, 192.0.2.x. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pkt.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void put16(uint8_t *p, unsigned v) { p[0] = v >> 8; p[1] = v; }

static struct cs_addr
A(const char *s)
{
	struct cs_addr a;

	if (!addr_parse(s, &a))
		abort();

	return a;
}

/* IPv4, proto, `extra` bytes of transport header and payload after a 20 byte header */
static size_t
mk4(uint8_t *out, const char *src, const char *dst, uint8_t proto, const uint8_t *l4, size_t l4len,
    unsigned fragword)
{
	struct cs_addr s = A(src), d = A(dst);

	memset(out, 0, 20);
	out[0] = 0x45;
	put16(out + 2, 20 + l4len);
	out[8] = 64;
	out[9] = proto;
	put16(out + 6, fragword);
	memcpy(out + 12, s.b + 12, 4);
	memcpy(out + 16, d.b + 12, 4);
	memcpy(out + 20, l4, l4len);
	return 20 + l4len;
}

static size_t
mk6(uint8_t *out, const char *src, const char *dst, uint8_t nh, const uint8_t *rest, size_t rlen)
{
	struct cs_addr s = A(src), d = A(dst);

	memset(out, 0, 40);
	out[0] = 0x60;
	put16(out + 4, rlen);
	out[6] = nh;
	out[7] = 64;
	memcpy(out + 8, s.b, 16);
	memcpy(out + 24, d.b, 16);
	memcpy(out + 40, rest, rlen);
	return 40 + rlen;
}

/* a UDP datagram from port 53 with a recognisable payload */
static size_t
udp53(uint8_t *out, size_t paylen)
{
	size_t i;

	memset(out, 0, 8);
	put16(out, 53);
	put16(out + 2, 40000);
	put16(out + 4, 8 + paylen);
	for (i = 0; i < paylen; i++)
		out[8 + i] = i + 1;
	return 8 + paylen;
}

static void
test_v4(void)
{
	uint8_t l4[200], p[300];
	struct pkt_l4 r;
	size_t n, l = udp53(l4, 40);
	struct cs_addr c = A("192.0.2.10");

	n = mk4(p, "198.51.100.1", "192.0.2.10", 17, l4, l, 0);
	CHECK(pkt_parse(p, n, false, &r) == 1);
	CHECK(r.proto == 17 && r.off == 20 && r.avail == l && r.claimed == l);
	CHECK(addr_is4(&r.src) && addr_is4(&r.dst) && addr_eq(&r.dst, &c));

	/* cut by the snap length */
	CHECK(pkt_parse(p, 30, false, &r) == 1 && r.avail == 10 && r.claimed == l);
	CHECK(pkt_parse(p, 20, false, &r) == 1 && r.avail == 0);
	CHECK(pkt_parse(p, 19, false, &r) == 0);

	/* options: header length 24 */
	{
		uint8_t q[320];

		memset(q, 0, sizeof(q));
		memcpy(q, p, 20);
		q[0] = 0x46;
		memcpy(q + 24, l4, l);
		put16(q + 2, 24 + l);
		CHECK(pkt_parse(q, 24 + l, false, &r) == 1 && r.off == 24 && r.avail == l);
		q[0] = 0x44;		/* header length 16: bogus */
		CHECK(pkt_parse(q, 24 + l, false, &r) == 0);
		q[0] = 0x4f;		/* 60 bytes, longer than the packet */
		put16(q + 2, 30);
		CHECK(pkt_parse(q, 30, false, &r) == 0);
	}

	/* fragments: later ones never; the first one only on request */
	n = mk4(p, "198.51.100.1", "192.0.2.10", 17, l4, l, 0x2000);	/* MF, offset 0 */
	CHECK(pkt_parse(p, n, false, &r) == 0 && pkt_parse(p, n, true, &r) == 1);
	n = mk4(p, "198.51.100.1", "192.0.2.10", 17, l4, l, 0x0010);	/* offset 16 */
	CHECK(pkt_parse(p, n, false, &r) == 0 && pkt_parse(p, n, true, &r) == 0);
	n = mk4(p, "198.51.100.1", "192.0.2.10", 17, l4, l, 0x4000);	/* DF only */
	CHECK(pkt_parse(p, n, false, &r) == 1);

	/* total length shorter than the header, or than the capture */
	n = mk4(p, "198.51.100.1", "192.0.2.10", 17, l4, l, 0);
	put16(p + 2, 10);
	CHECK(pkt_parse(p, n, false, &r) == 0);
	put16(p + 2, 20 + 20);
	CHECK(pkt_parse(p, n, false, &r) == 1 && r.avail == 20 && r.claimed == 20);

	/* neither IPv4 nor IPv6 */
	n = mk4(p, "198.51.100.1", "192.0.2.10", 17, l4, l, 0);
	p[0] = 0x55;
	CHECK(pkt_parse(p, n, false, &r) == 0);
}

static void
test_v6(void)
{
	uint8_t l4[200], p[400], rest[300];
	struct pkt_l4 r;
	size_t n, l = udp53(l4, 40);
	struct cs_addr c = A("2001:db8::10");

	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 17, l4, l);
	CHECK(pkt_parse(p, n, false, &r) == 1);
	CHECK(r.proto == 17 && r.off == 40 && r.avail == l && r.claimed == l);
	CHECK(!addr_is4(&r.dst) && addr_eq(&r.dst, &c));

	/* hop-by-hop (8 bytes) and destination options (16 bytes) before UDP */
	memset(rest, 0, sizeof(rest));
	rest[0] = 60; rest[1] = 0;				/* HBH, next: dest opts, 8 bytes */
	rest[8] = 17; rest[9] = 1;				/* dest opts, next: UDP, 16 bytes */
	memcpy(rest + 24, l4, l);
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 0, rest, 24 + l);
	CHECK(pkt_parse(p, n, false, &r) == 1 && r.proto == 17 && r.off == 40 + 24 && r.avail == l);

	/* a header that runs past the packet, or past the capture */
	CHECK(pkt_parse(p, 40 + 20, false, &r) == 0);
	rest[1] = 100;
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 0, rest, 24 + l);
	CHECK(pkt_parse(p, n, false, &r) == 0);

	/* fragment header: refused unless asked for, and then only the first fragment */
	memset(rest, 0, sizeof(rest));
	rest[0] = 17;				/* next: UDP; offset 0 */
	put16(rest + 2, 0x0001);		/* M flag */
	memcpy(rest + 8, l4, l);
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 44, rest, 8 + l);
	CHECK(pkt_parse(p, n, false, &r) == 0);
	CHECK(pkt_parse(p, n, true, &r) == 1 && r.proto == 17 && r.off == 48);
	put16(rest + 2, 0x00b9);		/* offset 23, M */
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 44, rest, 8 + l);
	CHECK(pkt_parse(p, n, true, &r) == 0);

	/* ESP, no next header, an unknown one: reported as the protocol, walk ends */
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 50, l4, l);
	CHECK(pkt_parse(p, n, true, &r) == 1 && r.proto == 50);
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 59, l4, l);
	CHECK(pkt_parse(p, n, true, &r) == 1 && r.proto == 59);

	/* a jumbo payload (length 0), a length beyond the capture, a length that is too small */
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 17, l4, l);
	put16(p + 4, 0);
	CHECK(pkt_parse(p, n, true, &r) == 0);
	put16(p + 4, 1000);
	CHECK(pkt_parse(p, n, true, &r) == 1 && r.avail == l && r.claimed == 1000);
	put16(p + 4, 4);
	CHECK(pkt_parse(p, n, true, &r) == 1 && r.avail == 4);	/* too short for UDP: the caller says no */
	CHECK(pkt_dns_reply(p, n, &(struct cs_addr){ { 0 } }, &(const uint8_t *){ NULL }, &(size_t){ 0 }) == 0);
}

static void
test_dns_reply(void)
{
	uint8_t l4[200], p[400], rest[300];
	struct cs_addr dst;
	const uint8_t *dns;
	size_t n, dlen, l = udp53(l4, 60), i;

	/* IPv4 */
	n = mk4(p, "198.51.100.1", "192.0.2.10", 17, l4, l, 0);
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 1);
	CHECK(dlen == 60 && dns == p + 28 && dns[0] == 1 && dns[59] == 60);
	CHECK(addr_is4(&dst) && addr_v4(&dst) == 0xc000020a);

	/* IPv6 */
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 17, l4, l);
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 1);
	CHECK(dlen == 60 && dns == p + 48 && dns[0] == 1 && !addr_is4(&dst));
	{
		struct cs_addr c = A("2001:db8::10");

		CHECK(addr_eq(&dst, &c));
	}

	/* cut by the snap length: the payload is cut to what is there */
	CHECK(pkt_dns_reply(p, 48 + 25, &dst, &dns, &dlen) == 1 && dlen == 25);
	CHECK(pkt_dns_reply(p, 48, &dst, &dns, &dlen) == 1 && dlen == 0);
	CHECK(pkt_dns_reply(p, 47, &dst, &dns, &dlen) == 0);

	/* the UDP length wins over the IP length when shorter, and 8 is the least */
	put16(p + 40 + 4, 8 + 10);
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 1 && dlen == 10);
	put16(p + 40 + 4, 7);
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 0);
	put16(p + 40 + 4, 8);
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 1 && dlen == 0);

	/* not port 53 as source, not UDP */
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 17, l4, l);
	put16(p + 40, 5353);
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 0);
	put16(p + 40, 53);
	p[6] = 6;
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 0);

	/* behind a hop-by-hop header, and the first fragment of a long reply */
	memset(rest, 0, sizeof(rest));
	rest[0] = 17;
	memcpy(rest + 8, l4, l);
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 0, rest, 8 + l);
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 1 && dlen == 60 && dns == p + 56);
	memset(rest, 0, 8);
	rest[0] = 17;
	put16(rest + 2, 0x0001);
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 44, rest, 8 + l);
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 1 && dlen == 60);
	put16(rest + 2, 0x0101);
	n = mk6(p, "2001:db8:ffff::53", "2001:db8::10", 44, rest, 8 + l);
	CHECK(pkt_dns_reply(p, n, &dst, &dns, &dlen) == 0);

	/* every cut and every damaged byte of both families: no crash, no overrun */
	for (i = 0; i < 2; i++) {
		size_t k;
		unsigned v;

		n = i ? mk6(p, "2001:db8:ffff::53", "2001:db8::10", 17, l4, l) :
		        mk4(p, "198.51.100.1", "192.0.2.10", 17, l4, l, 0);

		for (k = 0; k <= n; k++)
			pkt_dns_reply(p, k, &dst, &dns, &dlen);

		for (k = 0; k < 56; k++) {
			uint8_t keep = p[k];

			for (v = 0; v < 256; v += 17) {
				p[k] = v;
				if (pkt_dns_reply(p, n, &dst, &dns, &dlen))
					CHECK(dns >= p && dns + dlen <= p + n);
			}

			p[k] = keep;
		}
	}
}

int main(void)
{
	test_v4();
	test_v6();
	test_dns_reply();

	printf("test_pkt: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
