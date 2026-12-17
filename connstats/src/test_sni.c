/* SPDX-License-Identifier: ISC */
/* Host test of the TLS ClientHello server name parser and the two-segment
 * reassembly. Test data: example.com names, RFC 5737 / 10.0.0.x addresses. */
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "tls.h"
#include "sni.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* ---- a ClientHello builder ------------------------------------------ */

struct opt {
	const char *sni;	/* NULL: no server_name extension */
	bool grease;		/* GREASE cipher suite, extensions and name type */
	size_t keyshare;	/* bytes of an extension full of key share */
	bool no_ext;		/* no extensions at all */
};

static size_t
put16(uint8_t *p, unsigned v)
{
	p[0] = v >> 8;
	p[1] = v;
	return 2;
}

static size_t
build(const struct opt *o, uint8_t *out, size_t cap)
{
	uint8_t ext[4096];
	size_t el = 0, pos = 0, hs, i;

	if (o->grease) {
		el += put16(ext + el, 0x1a1a);	/* GREASE extension */
		el += put16(ext + el, 1);
		ext[el++] = 0;
	}

	if (o->sni) {
		size_t n = strlen(o->sni);
		size_t at;

		el += put16(ext + el, 0);
		el += put16(ext + el, n + 5 + (o->grease ? 3 : 0));
		at = el;
		el += put16(ext + el, n + 3 + (o->grease ? 3 : 0));

		if (o->grease) {		/* an unknown name type first */
			ext[el++] = 0x0a;
			el += put16(ext + el, 0);
		}

		ext[el++] = 0;
		el += put16(ext + el, n);
		memcpy(ext + el, o->sni, n);
		el += n;
		(void)at;
	}

	if (o->keyshare) {
		el += put16(ext + el, 0x0033);
		el += put16(ext + el, o->keyshare);
		memset(ext + el, 0xab, o->keyshare);
		el += o->keyshare;
	}

	/* handshake body */
	hs = 0;
	{
		uint8_t b[8192];
		size_t bl = 0;

		bl += put16(b + bl, 0x0303);
		for (i = 0; i < 32; i++)
			b[bl++] = i;
		b[bl++] = 32;			/* session id */
		for (i = 0; i < 32; i++)
			b[bl++] = 0x55;
		bl += put16(b + bl, o->grease ? 6 : 4);
		if (o->grease)
			bl += put16(b + bl, 0x2a2a);
		bl += put16(b + bl, 0x1301);
		bl += put16(b + bl, 0x1302);
		b[bl++] = 1;			/* compression */
		b[bl++] = 0;

		if (!o->no_ext) {
			bl += put16(b + bl, el);
			memcpy(b + bl, ext, el);
			bl += el;
		}

		hs = bl;

		out[pos++] = 0x16;
		out[pos++] = 3;
		out[pos++] = 1;
		pos += put16(out + pos, hs + 4);
		out[pos++] = 1;
		out[pos++] = 0;
		pos += put16(out + pos, hs);
		if (pos + hs > cap)
			abort();
		memcpy(out + pos, b, hs);
		pos += hs;
	}

	return pos;
}

/* ---- an IPv4/TCP packet around a payload ---------------------------- */

static size_t
packet(uint8_t *out, uint32_t src, uint32_t dst, unsigned sport, unsigned dport,
       uint32_t seq, unsigned flags, const uint8_t *pl, size_t plen)
{
	size_t tot = 20 + 20 + plen;

	memset(out, 0, 40);
	out[0] = 0x45;
	put16(out + 2, tot);
	out[8] = 64;
	out[9] = 6;
	out[12] = src >> 24; out[13] = src >> 16; out[14] = src >> 8; out[15] = src;
	out[16] = dst >> 24; out[17] = dst >> 16; out[18] = dst >> 8; out[19] = dst;
	put16(out + 20, sport);
	put16(out + 22, dport);
	out[24] = seq >> 24; out[25] = seq >> 16; out[26] = seq >> 8; out[27] = seq;
	out[32] = 0x50;
	out[33] = flags;
	if (plen)
		memcpy(out + 40, pl, plen);
	return tot;
}

#define CLIENT 0x0a000002u	/* 10.0.0.2 */
#define SERVER 0xc0000201u	/* 192.0.2.1 */

static void
test_parser(void)
{
	uint8_t h[8192];
	char name[TLS_SNI_MAX + 1];
	struct opt o = { .sni = "Www.Example.COM" };
	size_t n, i;
	int r;

	n = build(&o, h, sizeof(h));
	r = tls_parse_sni(h, n, name, sizeof(name));
	CHECK(r == 15);
	CHECK(!strcmp(name, "www.example.com"));

	/* extra bytes after the record are ignored */
	h[n] = 0x17;
	CHECK(tls_parse_sni(h, n + 1, name, sizeof(name)) == 15);

	/* GREASE everywhere */
	o.grease = true;
	n = build(&o, h, sizeof(h));
	r = tls_parse_sni(h, n, name, sizeof(name));
	CHECK(r == 15 && !strcmp(name, "www.example.com"));

	/* no SNI, no extensions */
	o = (struct opt){ .sni = NULL, .keyshare = 40 };
	n = build(&o, h, sizeof(h));
	CHECK(tls_parse_sni(h, n, name, sizeof(name)) == TLS_NO_SNI);
	o = (struct opt){ .no_ext = true };
	n = build(&o, h, sizeof(h));
	CHECK(tls_parse_sni(h, n, name, sizeof(name)) == TLS_NO_SNI);

	/* every truncation of a valid hello is incomplete, never a crash */
	o = (struct opt){ .sni = "example.com", .keyshare = 1200 };
	n = build(&o, h, sizeof(h));
	for (i = 0; i < n; i++)
		CHECK(tls_parse_sni(h, i, name, sizeof(name)) == TLS_INCOMPLETE);
	CHECK(tls_parse_sni(h, n, name, sizeof(name)) == 11);

	/* not TLS */
	CHECK(tls_parse_sni((const uint8_t *)"GET / HTTP/1.1\r\n", 16, name, sizeof(name)) == TLS_INVALID);
	{
		uint8_t v2[] = { 0x80, 0x2e, 0x01, 0x00, 0x02, 0, 0, 0 };

		CHECK(tls_parse_sni(v2, sizeof(v2), name, sizeof(name)) == TLS_NO_SNI);
	}
	CHECK(tls_parse_sni(h, 0, name, sizeof(name)) == TLS_INCOMPLETE);
	CHECK(tls_parse_sni(NULL, 10, name, sizeof(name)) == TLS_INCOMPLETE);
	CHECK(tls_parse_sni(h, n, name, 10) == TLS_INVALID);	/* buffer too small */

	/* names that are not host names */
	{
		const char *bad[] = { "exa mple.com", "ex\x01mple.com", ".example.com",
			"192.0.2.1", "10.0.0.2", "exämple.com", "a/b.example.com" };
		size_t k;

		for (k = 0; k < sizeof(bad) / sizeof(bad[0]); k++) {
			o = (struct opt){ .sni = bad[k] };
			n = build(&o, h, sizeof(h));
			CHECK(tls_parse_sni(h, n, name, sizeof(name)) == TLS_INVALID);
		}

		o = (struct opt){ .sni = "example.com." };		/* trailing dot dropped */
		n = build(&o, h, sizeof(h));
		CHECK(tls_parse_sni(h, n, name, sizeof(name)) == 11 && !strcmp(name, "example.com"));
	}

	/* a name of 253 bytes fits, 254 does not */
	{
		char big[300];

		memset(big, 'a', sizeof(big));
		big[253] = 0;
		o = (struct opt){ .sni = big };
		n = build(&o, h, sizeof(h));
		CHECK(tls_parse_sni(h, n, name, sizeof(name)) == 253);
		big[253] = 'a';
		big[254] = 0;
		n = build(&o, h, sizeof(h));
		CHECK(tls_parse_sni(h, n, name, sizeof(name)) == TLS_INVALID);
	}
}

/* every length field set to hostile values, and random damage */
static void
test_hostile(void)
{
	uint8_t h[4096], m[4096];
	char name[TLS_SNI_MAX + 1];
	struct opt o = { .sni = "example.com", .grease = true, .keyshare = 100 };
	size_t n = build(&o, h, sizeof(h)), i, j;
	static const uint8_t vals[] = { 0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff };
	unsigned seed = 12345;

	for (i = 0; i < n; i++) {
		for (j = 0; j < sizeof(vals); j++) {
			int r;

			memcpy(m, h, n);
			m[i] = vals[j];
			r = tls_parse_sni(m, n, name, sizeof(name));
			CHECK(r > 0 || r == TLS_INCOMPLETE || r == TLS_NO_SNI || r == TLS_INVALID);

			/* and cut at every length */
			r = tls_parse_sni(m, i, name, sizeof(name));
			CHECK(r < 0 || r > 0);
		}
	}

	/* two adjacent bytes at once: 16 bit length fields */
	for (i = 0; i + 1 < n; i++) {
		memcpy(m, h, n);
		m[i] = m[i + 1] = 0xff;
		tls_parse_sni(m, n, name, sizeof(name));
	}

	/* garbage that starts like a handshake record */
	for (i = 0; i < 20000; i++) {
		size_t l = rand_r(&seed) % 600;

		for (j = 0; j < l; j++)
			m[j] = rand_r(&seed);

		if (l > 5 && (i & 1)) {
			m[0] = 0x16;
			m[1] = 3;
			m[2] = 1;
			m[3] = 0;
			m[4] = l - 5 > 255 ? 255 : l - 5;
			if (l > 9)
				m[5] = 1;
		}

		tls_parse_sni(m, l, name, sizeof(name));
	}

	CHECK(1);
}

static void
test_reassembly(void)
{
	uint8_t h[4096], p[2048];
	struct opt o = { .sni = "pq.example.com", .keyshare = 1700 };
	size_t n = build(&o, h, sizeof(h)), pl;
	struct sni_hit hit;
	size_t cut = 1400;
	time_t t = 1000;
	size_t base0;

	sni_clear();
	base0 = sni_mem();
	CHECK(n > 1500 && n < 2000);

	/* one segment */
	{
		struct opt s = { .sni = "one.example.com" };
		size_t sn = build(&s, h, sizeof(h));

		pl = packet(p, CLIENT, SERVER, 40000, 443, 1, 0x18, h, sn);
		CHECK(sni_packet(p, pl, t, &hit) == 1);
		CHECK(!strcmp(hit.name, "one.example.com"));
		CHECK(hit.client == CLIENT && hit.server == SERVER && hit.key.dport == 443);
		CHECK(sni_mem() == base0);
	}

	/* two segments */
	n = build(&o, h, sizeof(h));
	pl = packet(p, CLIENT, SERVER, 40001, 443, 1000, 0x10, h, cut);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	pl = packet(p, CLIENT, SERVER, 40001, 443, 1000 + cut, 0x18, h + cut, n - cut);
	CHECK(sni_packet(p, pl, t, &hit) == 1);
	CHECK(!strcmp(hit.name, "pq.example.com"));
	CHECK(hit.key.sport == 40001);
	CHECK(sni_stat_reassembled == 1);

	/* the slot is free again: a lone second segment is nothing */
	CHECK(sni_packet(p, pl, t, &hit) == 0);

	/* sequence wrap */
	pl = packet(p, CLIENT, SERVER, 40002, 443, 0xffffff00u, 0x10, h, cut);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	pl = packet(p, CLIENT, SERVER, 40002, 443, 0xffffff00u + (uint32_t)cut, 0x18, h + cut, n - cut);
	CHECK(sni_packet(p, pl, t, &hit) == 1);

	/* a retransmission of the first segment does not spoil the wait */
	pl = packet(p, CLIENT, SERVER, 40003, 443, 1000, 0x10, h, cut);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	pl = packet(p, CLIENT, SERVER, 40003, 443, 1000 + cut, 0x18, h + cut, n - cut);
	CHECK(sni_packet(p, pl, t, &hit) == 1);

	/* too late */
	pl = packet(p, CLIENT, SERVER, 40004, 443, 1000, 0x10, h, cut);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	pl = packet(p, CLIENT, SERVER, 40004, 443, 1000 + cut, 0x18, h + cut, n - cut);
	CHECK(sni_packet(p, pl, t + SNI_TIMEOUT + 1, &hit) == 0);

	/* the wrong sequence number: dropped, and the flow is not stuck */
	pl = packet(p, CLIENT, SERVER, 40005, 443, 1000, 0x10, h, cut);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	pl = packet(p, CLIENT, SERVER, 40005, 443, 5000, 0x18, h + cut, n - cut);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	sni_gc(t + 10);
	CHECK(sni_mem() == base0);

	/* a different flow's second segment does not complete it */
	pl = packet(p, CLIENT, SERVER, 40006, 443, 1000, 0x10, h, cut);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	pl = packet(p, CLIENT + 1, SERVER, 40006, 443, 1000 + cut, 0x18, h + cut, n - cut);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	sni_clear();

	/* the table is bounded: many half-open flows, the oldest make room */
	{
		size_t base = sni_mem(), i;

		for (i = 0; i < 100; i++) {
			pl = packet(p, CLIENT, SERVER, 41000 + i, 443, 1, 0x10, h, cut);
			sni_packet(p, pl, t + i / 50, &hit);
		}

		CHECK(sni_mem() <= base + SNI_SLOTS * cut);
		sni_gc(t + 100);
		CHECK(sni_mem() == base);
	}
}

/* the segment API does not care about the IP version: an IPv6 key reassembles too */
static void
test_segment_v6(void)
{
	uint8_t h[4096];
	struct opt o = { .sni = "v6.example.com", .keyshare = 1700 };
	size_t n = build(&o, h, sizeof(h)), cut = 1300;
	struct sni_key k, k2;
	struct sni_hit hit;

	memset(&k, 0, sizeof(k));
	k.src[0] = 0x20; k.src[1] = 0x01; k.src[2] = 0x0d; k.src[3] = 0xb8; k.src[15] = 2;
	k.dst[0] = 0x20; k.dst[1] = 0x01; k.dst[2] = 0x0d; k.dst[3] = 0xb8; k.dst[15] = 1;
	k.sport = 50000;
	k.dport = 443;
	k2 = k;
	k2.src[15] = 3;

	sni_clear();
	CHECK(sni_segment(&k, 10, h, cut, 1, &hit) == 0);
	CHECK(sni_segment(&k2, 10 + cut, h + cut, n - cut, 1, &hit) == 0);	/* other host */
	CHECK(sni_segment(&k, 10 + cut, h + cut, n - cut, 1, &hit) == 1);
	CHECK(!strcmp(hit.name, "v6.example.com") && hit.client == 0 && hit.key.src[15] == 2);
	sni_clear();
}

static void
test_packets(void)
{
	uint8_t h[4096], p[4096], q[64];
	struct opt o = { .sni = "example.com" };
	size_t n = build(&o, h, sizeof(h)), pl;
	struct sni_hit hit;
	time_t t = 5000;

	sni_clear();

	/* SYN with data, RST: nothing */
	pl = packet(p, CLIENT, SERVER, 1, 443, 1, 0x02, h, n);
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	pl = packet(p, CLIENT, SERVER, 1, 443, 1, 0x04, h, n);
	CHECK(sni_packet(p, pl, t, &hit) == 0);

	/* no payload */
	pl = packet(p, CLIENT, SERVER, 1, 443, 1, 0x10, h, 0);
	CHECK(sni_packet(p, pl, t, &hit) == 0);

	/* not TCP, not IPv4, fragment */
	pl = packet(p, CLIENT, SERVER, 1, 443, 1, 0x18, h, n);
	p[9] = 17;
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	p[9] = 6;
	p[0] = 0x65;
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	p[0] = 0x45;
	p[7] = 8;
	CHECK(sni_packet(p, pl, t, &hit) == 0);
	p[7] = 0;
	CHECK(sni_packet(p, pl, t, &hit) == 1);

	/* every cut of the packet, and damaged header fields: no crash */
	{
		size_t i;

		for (i = 0; i <= pl; i++)
			sni_packet(p, i, t, &hit);

		for (i = 0; i < 40; i++) {
			uint8_t v;

			for (v = 0; v < 255; v += 51) {
				memcpy(q, p, 40);
				q[i] = v;
				sni_packet(q, 40, t, &hit);
				sni_packet(q, 40 + 5, t, &hit);
			}
		}
	}

	/* the snap length cut a long hello: nothing parsed, nothing kept forever */
	{
		struct opt big = { .sni = "big.example.com", .keyshare = 3000 };
		uint8_t hb[8192];
		size_t bn = build(&big, hb, sizeof(hb));

		pl = packet(p, CLIENT, SERVER, 2, 443, 1, 0x18, hb, bn > 1500 ? 1500 : bn);
		CHECK(sni_packet(p, pl, t, &hit) == 0);
		sni_gc(t + 10);
	}

	/* TCP options: header longer than 20 bytes */
	{
		uint8_t w[4096];

		memset(w, 0, sizeof(w));
		memcpy(w, p, 20);
		memcpy(w + 20, p + 20, 20);
		w[32] = 0x80;			/* 32 byte header */
		memcpy(w + 52, h, n);
		put16(w + 2, 52 + n);
		CHECK(sni_packet(w, 52 + n, t, &hit) == 1);
	}
}

int main(void)
{
	test_parser();
	test_hostile();
	test_reassembly();
	test_packets();
	test_segment_v6();
	sni_clear();

	printf("test_sni: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
