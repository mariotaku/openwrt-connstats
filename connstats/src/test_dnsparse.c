/* SPDX-License-Identifier: ISC */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "dnsparse.h"

static int failures, checks;

#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

struct pkt {
	uint8_t b[1500];
	size_t n;
};

static void p8(struct pkt *p, int v) { p->b[p->n++] = v; }
static void p16(struct pkt *p, int v) { p8(p, v >> 8); p8(p, v); }
static void p32(struct pkt *p, uint32_t v) { p16(p, v >> 16); p16(p, v & 0xffff); }

/* plain (uncompressed) name, returns offset */
static size_t pname(struct pkt *p, const char *name)
{
	size_t off = p->n;
	const char *s = name, *e;

	while (*s) {
		e = strchr(s, '.');
		if (!e)
			e = s + strlen(s);
		p8(p, e - s);
		memcpy(p->b + p->n, s, e - s);
		p->n += e - s;
		s = *e ? e + 1 : e;
	}
	p8(p, 0);
	return off;
}

static void ptr(struct pkt *p, size_t off) { p16(p, 0xc000 | off); }

static void hdr(struct pkt *p, int flags, int an)
{
	p->n = 0;
	p16(p, 0x1234);
	p16(p, flags);
	p16(p, 1);
	p16(p, an);
	p16(p, 0);
	p16(p, 0);
}

static void rr_a(struct pkt *p, size_t nameoff, const uint8_t ip[4], int ttl)
{
	ptr(p, nameoff);
	p16(p, 1); p16(p, 1); p32(p, ttl); p16(p, 4);
	memcpy(p->b + p->n, ip, 4); p->n += 4;
}

static void test_basic(void)
{
	struct pkt p;
	struct dns_result r;
	const uint8_t ip[4] = { 93, 184, 216, 34 };
	size_t q;

	hdr(&p, 0x8180, 1);
	q = pname(&p, "WWW.Example.COM");
	p16(&p, 1); p16(&p, 1);
	rr_a(&p, q, ip, 60);

	CHECK(dns_parse_reply(p.b, p.n, &r) == 1);
	CHECK(!strcmp(r.qname, "www.example.com"));
	CHECK(r.a[0].family == 4 && !memcmp(r.a[0].addr, ip, 4) && r.a[0].ttl == 60);
}

static void test_cname_chain(void)
{
	struct pkt p;
	struct dns_result r;
	const uint8_t ip1[4] = { 1, 2, 3, 4 }, ip2[4] = { 5, 6, 7, 8 };
	size_t q, c1, c2, rdl;

	hdr(&p, 0x8180, 4);
	q = pname(&p, "www.shop.example");
	p16(&p, 1); p16(&p, 1);

	/* www.shop.example CNAME edge.cdn.example */
	ptr(&p, q); p16(&p, 5); p16(&p, 1); p32(&p, 300);
	rdl = p.n; p16(&p, 0);
	c1 = p.n; pname(&p, "edge.cdn.example");
	p.b[rdl] = (p.n - rdl - 2) >> 8; p.b[rdl + 1] = (p.n - rdl - 2);

	/* edge.cdn.example CNAME node7.cdn.example (target uses pointer to suffix) */
	ptr(&p, c1); p16(&p, 5); p16(&p, 1); p32(&p, 300);
	rdl = p.n; p16(&p, 0);
	c2 = p.n; p8(&p, 5); memcpy(p.b + p.n, "node7", 5); p.n += 5;
	ptr(&p, c1 + 5);		/* ".cdn.example" via compression */
	p.b[rdl] = (p.n - rdl - 2) >> 8; p.b[rdl + 1] = (p.n - rdl - 2);

	rr_a(&p, c2, ip1, 30);
	rr_a(&p, c2, ip2, 30);

	CHECK(dns_parse_reply(p.b, p.n, &r) == 2);
	CHECK(!strcmp(r.qname, "www.shop.example"));
	CHECK(!memcmp(r.a[0].addr, ip1, 4));
	CHECK(!memcmp(r.a[1].addr, ip2, 4));
}

static void rr_a_named(struct pkt *p, const char *name, const uint8_t ip[4])
{
	pname(p, name);
	p16(p, 1); p16(p, 1); p32(p, 10); p16(p, 4);
	memcpy(p->b + p->n, ip, 4); p->n += 4;
}

static void test_unrelated_and_order(void)
{
	struct pkt p;
	struct dns_result r;
	const uint8_t ip1[4] = { 9, 9, 9, 9 }, ip2[4] = { 8, 8, 4, 4 };
	size_t q, rdl;

	/* A record placed before its CNAME, plus an unrelated A record */
	hdr(&p, 0x8180, 3);
	q = pname(&p, "a.example");
	p16(&p, 1); p16(&p, 1);
	rr_a_named(&p, "b.example", ip1);
	rr_a_named(&p, "evil.test", ip2);
	ptr(&p, q); p16(&p, 5); p16(&p, 1); p32(&p, 10);
	rdl = p.n; p16(&p, 0);
	pname(&p, "b.example");
	p.b[rdl] = (p.n - rdl - 2) >> 8; p.b[rdl + 1] = (p.n - rdl - 2);

	CHECK(dns_parse_reply(p.b, p.n, &r) == 1);
	CHECK(!memcmp(r.a[0].addr, ip1, 4));
}

static void test_aaaa(void)
{
	struct pkt p;
	struct dns_result r;
	size_t q;
	int i;

	hdr(&p, 0x8180, 1);
	q = pname(&p, "v6.example");
	p16(&p, 28); p16(&p, 1);
	ptr(&p, q); p16(&p, 28); p16(&p, 1); p32(&p, 5); p16(&p, 16);
	for (i = 0; i < 16; i++)
		p8(&p, i + 1);

	CHECK(dns_parse_reply(p.b, p.n, &r) == 1);
	CHECK(r.a[0].family == 6 && r.a[0].addr[15] == 16);
}

static void test_not_response(void)
{
	struct pkt p;
	struct dns_result r;
	const uint8_t ip[4] = { 1, 1, 1, 1 };
	size_t q;

	hdr(&p, 0x0100, 1);	/* QR=0 */
	q = pname(&p, "x.example");
	p16(&p, 1); p16(&p, 1);
	rr_a(&p, q, ip, 1);
	CHECK(dns_parse_reply(p.b, p.n, &r) == -1);
}

static void test_truncated_everywhere(void)
{
	struct pkt p;
	struct dns_result r;
	const uint8_t ip[4] = { 1, 2, 3, 4 };
	size_t q, i;

	hdr(&p, 0x8180, 2);
	q = pname(&p, "t.example");
	p16(&p, 1); p16(&p, 1);
	rr_a(&p, q, ip, 1);
	rr_a(&p, q, ip, 1);

	/* every prefix must be handled without crashing; the full one has 2 */
	for (i = 0; i <= p.n; i++) {
		int rc = dns_parse_reply(p.b, i, &r);
		CHECK(rc >= -1 && rc <= 2);
	}
	CHECK(dns_parse_reply(p.b, p.n, &r) == 2);
	/* cut in the middle of the second record: first still returned */
	CHECK(dns_parse_reply(p.b, p.n - 3, &r) == 1);
}

static void test_pointer_loop(void)
{
	struct pkt p;
	struct dns_result r;

	/* question name is a pointer to itself */
	hdr(&p, 0x8180, 0);
	ptr(&p, 12);
	p16(&p, 1); p16(&p, 1);
	CHECK(dns_parse_reply(p.b, p.n, &r) == -1);

	/* two pointers pointing at each other */
	hdr(&p, 0x8180, 0);
	ptr(&p, 14);
	ptr(&p, 12);
	p16(&p, 1); p16(&p, 1);
	CHECK(dns_parse_reply(p.b, p.n, &r) == -1);
}

static void test_cname_loop(void)
{
	struct pkt p;
	struct dns_result r;
	const uint8_t ip[4] = { 1, 2, 3, 4 };
	size_t rdl;

	hdr(&p, 0x8180, 3);
	pname(&p, "loop.example");
	p16(&p, 1); p16(&p, 1);
	/* a -> b, b -> a: never reaches the question name */
	pname(&p, "a.loop.example"); p16(&p, 5); p16(&p, 1); p32(&p, 1);
	rdl = p.n; p16(&p, 0);
	pname(&p, "b.loop.example");
	p.b[rdl + 1] = p.n - rdl - 2;
	pname(&p, "b.loop.example"); p16(&p, 5); p16(&p, 1); p32(&p, 1);
	rdl = p.n; p16(&p, 0);
	pname(&p, "a.loop.example");
	p.b[rdl + 1] = p.n - rdl - 2;
	rr_a_named(&p, "a.loop.example", ip);
	CHECK(dns_parse_reply(p.b, p.n, &r) == 0);
}

static void test_garbage(void)
{
	struct dns_result r;
	uint8_t buf[600];
	unsigned int seed = 12345;
	int i, j;

	CHECK(dns_parse_reply(NULL, 0, &r) == -1);
	CHECK(dns_parse_reply((const uint8_t *)"\0\0", 2, &r) == -1);

	for (i = 0; i < 20000; i++) {
		size_t len = rand_r(&seed) % sizeof(buf);

		for (j = 0; j < (int)len; j++)
			buf[j] = rand_r(&seed);

		if (len > 12 && (i & 1)) {
			buf[2] = 0x81; buf[3] = 0x80;
			buf[4] = 0; buf[5] = 1;
			buf[6] = 0; buf[7] = rand_r(&seed) % 6;
		}

		dns_parse_reply(buf, len, &r);
	}
	CHECK(1);
}

int main(void)
{
	test_basic();
	test_cname_chain();
	test_unrelated_and_order();
	test_aaaa();
	test_not_response();
	test_truncated_everywhere();
	test_pointer_loop();
	test_cname_loop();
	test_garbage();

	printf("dnsparse: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
