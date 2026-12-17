/* SPDX-License-Identifier: ISC */
/*
 * TLS ClientHello server name from NFLOG copies of the first packets of a
 * client's TCP stream. A hello with post-quantum key shares is about 1.8 KB
 * and so spans two segments: the first is kept (a few KB at most, for two
 * seconds) until the second arrives. Everything here is untrusted input.
 */

#include <stdlib.h>
#include <string.h>

#include <stdbool.h>
#include "sni.h"

struct slot {
	bool used;
	struct sni_key key;
	uint32_t seq;		/* sequence number of data[0] */
	size_t len;
	time_t ts;
	uint8_t *data;
};

static struct slot slots[SNI_SLOTS];
static size_t mem;

unsigned long sni_stat_hellos, sni_stat_names, sni_stat_reassembled, sni_stat_dropped;

static void
slot_free(struct slot *s)
{
	free(s->data);
	mem -= s->len;
	memset(s, 0, sizeof(*s));
}

void
sni_gc(time_t now)
{
	int i;

	for (i = 0; i < SNI_SLOTS; i++)
		if (slots[i].used && now - slots[i].ts > SNI_TIMEOUT)
			slot_free(&slots[i]);
}

void
sni_clear(void)
{
	int i;

	for (i = 0; i < SNI_SLOTS; i++)
		if (slots[i].used)
			slot_free(&slots[i]);
}

size_t
sni_mem(void)
{
	return mem + sizeof(slots);
}

static struct slot *
slot_find(const struct sni_key *k)
{
	int i;

	for (i = 0; i < SNI_SLOTS; i++) {
		struct slot *s = &slots[i];

		if (s->used && !memcmp(&s->key, k, sizeof(*k)))
			return s;
	}

	return NULL;
}

static struct slot *
slot_new(void)
{
	struct slot *old = NULL;
	int i;

	for (i = 0; i < SNI_SLOTS; i++) {
		if (!slots[i].used)
			return &slots[i];

		if (!old || slots[i].ts < old->ts)
			old = &slots[i];
	}

	slot_free(old);
	return old;
}

static uint32_t
rd32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

static void
v4_mapped(uint8_t *out, const uint8_t *a)
{
	memset(out, 0, 10);
	out[10] = out[11] = 0xff;
	memcpy(out + 12, a, 4);
}

int
sni_packet(const uint8_t *ip, size_t len, time_t now, struct sni_hit *hit)
{
	size_t ihl, tl, thl, off, plen, totlen;
	struct sni_key k;

	if (len < 20 || (ip[0] >> 4) != 4 || ip[9] != 6)
		return 0;

	ihl = (ip[0] & 0xf) * 4;
	totlen = ((size_t)ip[2] << 8) | ip[3];

	if (ihl < 20 || len < ihl + 20 || totlen < ihl + 20)
		return 0;

	/* only the first fragment has a TCP header; a fragmented hello is not
	 * worth the trouble */
	if (((ip[6] & 0x3f) << 8 | ip[7]) != 0)
		return 0;

	tl = totlen < len ? totlen : len;	/* the snap length may cut it */
	thl = (size_t)(ip[ihl + 12] >> 4) * 4;

	if (thl < 20 || tl < ihl + thl)
		return 0;

	/* SYN, RST: no data worth reading (FIN with data is fine) */
	if (ip[ihl + 13] & 0x06)
		return 0;

	off = ihl + thl;
	plen = tl - off;
	if (!plen)
		return 0;

	memset(&k, 0, sizeof(k));
	v4_mapped(k.src, ip + 12);
	v4_mapped(k.dst, ip + 16);
	k.sport = (ip[ihl] << 8) | ip[ihl + 1];
	k.dport = (ip[ihl + 2] << 8) | ip[ihl + 3];

	if (!sni_segment(&k, rd32(ip + ihl + 4), ip + off, plen, now, hit))
		return 0;

	hit->client = rd32(ip + 12);
	hit->server = rd32(ip + 16);
	return 1;
}

int
sni_segment(const struct sni_key *k, uint32_t seq, const uint8_t *pl, size_t plen,
            time_t now, struct sni_hit *hit)
{
	struct slot *s;
	int r;

	hit->client = hit->server = 0;
	hit->key = *k;

	sni_gc(now);
	s = slot_find(k);

	if (s) {
		uint8_t *buf;
		size_t total;

		if (seq != s->seq + (uint32_t)s->len) {
			/* a retransmission of the first segment, or out of order:
			 * keep waiting for the next one in sequence */
			if (seq == s->seq)
				return 0;

			slot_free(s);
			sni_stat_dropped++;
			return 0;
		}

		total = s->len + plen;
		buf = malloc(total);
		if (!buf) {
			slot_free(s);
			return 0;
		}

		memcpy(buf, s->data, s->len);
		memcpy(buf + s->len, pl, plen);
		slot_free(s);			/* two segments is all we try */

		r = tls_parse_sni(buf, total, hit->name, sizeof(hit->name));
		free(buf);

		if (r > 0) {
			sni_stat_reassembled++;
			sni_stat_names++;
			return 1;
		}

		sni_stat_dropped++;
		return 0;
	}

	/* a stream's hello starts with a handshake record */
	if (pl[0] != 0x16 && !(pl[0] & 0x80))
		return 0;

	r = tls_parse_sni(pl, plen, hit->name, sizeof(hit->name));

	if (r > 0) {
		sni_stat_hellos++;
		sni_stat_names++;
		return 1;
	}

	if (r == TLS_INCOMPLETE) {
		uint8_t *copy;

		if (plen > 2048)
			return 0;

		sni_stat_hellos++;
		s = slot_new();
		copy = malloc(plen);

		if (!copy)
			return 0;

		s->used = true;
		s->key = *k;
		s->seq = seq;
		s->len = plen;
		s->ts = now;
		s->data = copy;
		memcpy(copy, pl, plen);
		mem += plen;
		return 0;
	}

	if (r != TLS_NO_SNI)
		sni_stat_dropped++;
	else
		sni_stat_hellos++;

	return 0;
}
