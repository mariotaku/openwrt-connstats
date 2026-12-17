/* SPDX-License-Identifier: ISC */
/* Host test of the reverse DNS hint core: query packets, reply parsing,
 * caching, TTL clamps, rate limit and daily budget. No sockets. Test data:
 * RFC 5737 / 10.0.0.x addresses, example.com names. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include "ptr.h"
#include "dnsparse.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static uint32_t
ip(const char *s)
{
	struct in_addr a;

	inet_pton(AF_INET, s, &a);
	return ntohl(a.s_addr);
}

static size_t
put_name(uint8_t *p, const char *name)
{
	size_t pos = 0, i = 0;

	while (name[i]) {
		size_t l = strcspn(name + i, ".");

		p[pos++] = l;
		memcpy(p + pos, name + i, l);
		pos += l;
		i += l + (name[i + l] == '.');
	}

	p[pos++] = 0;
	return pos;
}

struct rr {
	const char *owner;
	int type;
	uint32_t ttl;
	const char *target;
};

/* a reply to the query q (as sent): copies id and question, then the records */
static size_t
reply(const uint8_t *q, size_t qlen, int rcode, const struct rr *rr, int n, uint8_t *out)
{
	size_t pos = qlen, i;
	int k;

	memcpy(out, q, qlen);
	out[2] = 0x81;		/* QR RD */
	out[3] = 0x80 | rcode;	/* RA */
	out[6] = 0;
	out[7] = n;

	for (k = 0; k < n; k++) {
		uint8_t rd[300];
		size_t rl = put_name(rd, rr[k].target);

		pos += put_name(out + pos, rr[k].owner);
		out[pos++] = 0;
		out[pos++] = rr[k].type;
		out[pos++] = 0;
		out[pos++] = 1;
		out[pos++] = rr[k].ttl >> 24;
		out[pos++] = rr[k].ttl >> 16;
		out[pos++] = rr[k].ttl >> 8;
		out[pos++] = rr[k].ttl;
		out[pos++] = rl >> 8;
		out[pos++] = rl;
		for (i = 0; i < rl; i++)
			out[pos++] = rd[i];
	}

	return pos;
}

static size_t
next_q(time_t now, uint8_t *q)
{
	return ptr_next_query(now, q, PTR_QUERY_MAX);
}

static const char *X = "192.0.2.10";

static void
test_query(void)
{
	uint8_t q[PTR_QUERY_MAX];
	size_t n = ptr_build_query(ip(X), 0x1234, q, sizeof(q));
	static struct dns_ptr_result res;

	CHECK(n == 12 + 1 + 2 + 1 + 1 + 1 + 3 + 1 + 7 + 1 + 4 + 5 + 1 + 1 + 4 - 1 + 0 || n > 12);
	CHECK(q[0] == 0x12 && q[1] == 0x34 && q[2] == 0x01 && q[5] == 1);
	CHECK(n == 12 + (1 + 2) + (1 + 1) + (1 + 1) + (1 + 3) + (1 + 7) + (1 + 4) + 1 + 4);
	CHECK(ptr_build_query(ip(X), 1, q, 10) == 0);

	/* our own query is not a reply */
	CHECK(dns_parse_ptr(q, n, &res) == -1);
}

static void
test_reply(void)
{
	uint8_t q[PTR_QUERY_MAX], r[600];
	static struct dns_ptr_result res;
	size_t qn = ptr_build_query(ip(X), 7, q, sizeof(q)), rn;
	struct rr good[] = { { "10.2.0.192.in-addr.arpa", 12, 3600, "Host-1.Example.COM" } };
	struct rr cname[] = {
		{ "10.2.0.192.in-addr.arpa", 5, 60, "10.0-26.2.0.192.in-addr.arpa" },
		{ "10.0-26.2.0.192.in-addr.arpa", 12, 100, "host.example.com" } };
	struct rr stray[] = { { "11.2.0.192.in-addr.arpa", 12, 100, "other.example.com" } };

	rn = reply(q, qn, 0, good, 1, r);
	CHECK(dns_parse_ptr(r, rn, &res) == 1);
	CHECK(!strcmp(res.name, "host-1.example.com") && res.ttl == 3600 && res.rcode == 0);
	CHECK(!strcmp(res.qname, "10.2.0.192.in-addr.arpa"));

	rn = reply(q, qn, 0, cname, 2, r);
	CHECK(dns_parse_ptr(r, rn, &res) == 1 && !strcmp(res.name, "host.example.com"));

	rn = reply(q, qn, 0, stray, 1, r);
	CHECK(dns_parse_ptr(r, rn, &res) == 0);		/* not for our question */

	rn = reply(q, qn, 3, NULL, 0, r);
	CHECK(dns_parse_ptr(r, rn, &res) == 0 && res.rcode == 3);
	rn = reply(q, qn, 2, NULL, 0, r);
	CHECK(dns_parse_ptr(r, rn, &res) == 0 && res.rcode == 2);

	/* every truncation: a result or an error, never a crash */
	rn = reply(q, qn, 0, cname, 2, r);
	{
		size_t i;

		for (i = 0; i <= rn; i++)
			dns_parse_ptr(r, i, &res);
	}
	/* a compression loop */
	rn = reply(q, qn, 0, good, 1, r);
	r[qn] = 0xc0;
	r[qn + 1] = qn;
	dns_parse_ptr(r, rn, &res);
}

static void
answer(uint32_t addr, const char *name, uint32_t ttl, int rcode, time_t now)
{
	uint8_t q[PTR_QUERY_MAX], r[600];
	size_t n = next_q(now, q), rn;
	char owner[64];
	struct rr rr;

	CHECK(n > 0);
	snprintf(owner, sizeof(owner), "%u.%u.%u.%u.in-addr.arpa", addr & 0xff, (addr >> 8) & 0xff,
	         (addr >> 16) & 0xff, addr >> 24);
	rr = (struct rr){ owner, 12, ttl, name ? name : "x" };
	rn = reply(q, n, rcode, &rr, name ? 1 : 0, r);
	CHECK(ptr_handle_reply(r, rn, now));
}

static void
test_cache(void)
{
	uint8_t q[PTR_QUERY_MAX], r[600];
	time_t t = 10000;
	size_t n, rn, mem0;
	struct rr rr;

	ptr_clear();
	mem0 = ptr_mem();

	CHECK(ptr_lookup(ip(X), t) == NULL);
	CHECK(!ptr_busy());

	ptr_want(ip(X), t);
	CHECK(ptr_busy());
	ptr_want(ip(X), t);			/* once */

	n = next_q(t, q);
	CHECK(n > 0 && next_q(t, q) == 0);	/* nothing else wanted */
	CHECK(ptr_lookup(ip(X), t) == NULL);	/* not answered yet */
	ptr_want(ip(X), t);			/* in flight: not asked again */
	CHECK(next_q(t + 5, q) == 0);

	rr = (struct rr){ "10.2.0.192.in-addr.arpa", 12, 10, "Host.Example.com" };
	rn = reply(q, n, 0, &rr, 1, r);
	CHECK(ptr_handle_reply(r, rn, t));
	CHECK(!ptr_busy());
	CHECK(!strcmp(ptr_lookup(ip(X), t), "host.example.com"));
	CHECK(ptr_count() == 1 && ptr_mem() > mem0);

	/* the same answer again, or one nobody asked for: not ours */
	CHECK(!ptr_handle_reply(r, rn, t));

	/* a TTL of 10 s is raised to the minimum */
	CHECK(ptr_lookup(ip(X), t + PTR_TTL_MIN - 1) != NULL);
	CHECK(ptr_lookup(ip(X), t + PTR_TTL_MIN) == NULL);
	ptr_want(ip(X), t + 100);		/* not stale: no new query */
	CHECK(!ptr_busy());

	/* stale: asked again, the old name keeps showing meanwhile */
	ptr_want(ip(X), t + PTR_TTL_MIN + 1);
	CHECK(ptr_busy());
	CHECK(ptr_lookup(ip(X), t + PTR_TTL_MIN + 1) != NULL);
	answer(ip(X), "new.example.com", 86400 * 30, 0, t + PTR_TTL_MIN + 1);
	CHECK(!strcmp(ptr_lookup(ip(X), t + PTR_TTL_MIN + 2), "new.example.com"));
	CHECK(ptr_count() == 1);

	/* a huge TTL is cut to a day */
	CHECK(ptr_lookup(ip(X), t + PTR_TTL_MIN + 1 + PTR_TTL_MAX - 1) != NULL);
	CHECK(ptr_lookup(ip(X), t + PTR_TTL_MIN + 1 + PTR_TTL_MAX) == NULL);

	ptr_clear();
	CHECK(ptr_mem() == mem0 && ptr_count() == 0);
}

static void
test_negative(void)
{
	time_t t = 20000;
	uint8_t q[PTR_QUERY_MAX];

	ptr_clear();
	ptr_want(ip(X), t);
	answer(ip(X), NULL, 0, 3, t);			/* NXDOMAIN */
	CHECK(ptr_lookup(ip(X), t) == NULL && !ptr_busy());
	ptr_want(ip(X), t + 100);			/* cached as negative */
	CHECK(!ptr_busy());
	ptr_want(ip(X), t + PTR_NEG_TTL + 1);
	CHECK(ptr_busy());
	CHECK(next_q(t + PTR_NEG_TTL + 1, q) > 0);

	/* SERVFAIL: failed, retried later than a negative answer */
	ptr_clear();
	ptr_want(ip(X), t);
	answer(ip(X), NULL, 0, 2, t);
	ptr_want(ip(X), t + PTR_FAIL_TTL - 1);
	CHECK(!ptr_busy());
	ptr_want(ip(X), t + PTR_FAIL_TTL + 1);
	CHECK(ptr_busy());

	/* a timeout is cached as failed too */
	ptr_clear();
	ptr_want(ip(X), t);
	CHECK(next_q(t, q) > 0 && ptr_busy());
	ptr_expire(t + PTR_TIMEOUT - 1);
	CHECK(ptr_busy());
	ptr_expire(t + PTR_TIMEOUT);
	CHECK(!ptr_busy() && ptr_stat_timeouts == 1);
	ptr_want(ip(X), t + PTR_TIMEOUT + 1);
	CHECK(!ptr_busy());

	/* an unusable name is a negative answer, never shown */
	ptr_clear();
	ptr_want(ip(X), t);
	answer(ip(X), "bad name!.example.com", 600, 0, t);
	CHECK(ptr_lookup(ip(X), t) == NULL);
	ptr_clear();
	ptr_want(ip(X), t);
	answer(ip(X), "<script>.example.com", 600, 0, t);
	CHECK(ptr_lookup(ip(X), t) == NULL);

	/* a long name is cut */
	{
		char big[200];

		memset(big, 'a', 60);
		big[60] = '.';
		memset(big + 61, 'b', 60);
		big[121] = '.';
		memcpy(big + 122, "com", 4);
		ptr_clear();
		ptr_want(ip(X), t);
		answer(ip(X), big, 600, 0, t);
		CHECK(ptr_lookup(ip(X), t) && strlen(ptr_lookup(ip(X), t)) == PTR_NAME_MAX);
	}
	ptr_clear();
}

static void
test_limits(void)
{
	uint8_t q[PTR_QUERY_MAX];
	time_t t = 30000;
	int i, sent;

	/* one query per second */
	ptr_clear();
	for (i = 0; i < 10; i++)
		ptr_want(ip("192.0.2.0") + i, t);
	CHECK(next_q(t, q) > 0);
	CHECK(next_q(t, q) == 0);
	CHECK(next_q(t + PTR_MIN_GAP, q) > 0);
	CHECK(next_q(t + PTR_MIN_GAP, q) == 0);

	/* and at most PTR_MAX_INFLIGHT outstanding */
	CHECK(next_q(t + 2, q) > 0);
	CHECK(next_q(t + 3, q) > 0);
	CHECK(next_q(t + 3, q) == 0);
	CHECK(next_q(t + 4, q) == 0);			/* 4 in flight now */
	ptr_expire(t + 3 + PTR_TIMEOUT);		/* t, t+1, t+2 time out */
	CHECK(next_q(t + 3 + PTR_TIMEOUT, q) > 0);

	/* the daily budget */
	ptr_clear();
	sent = 0;
	for (i = 0; i < 2000; i++) {
		time_t now = t + i * 2;

		ptr_want(0xc6336400u + i, now);		/* 198.51.100.x and up */
		ptr_expire(now);
		if (next_q(now, q))
			sent++;
	}
	CHECK(sent == PTR_PER_DAY);
	CHECK(ptr_budget_left(t + 4000) == 0 && ptr_stat_budget_denied > 0);

	/* a day later it starts again */
	CHECK(ptr_budget_left(t + 86400 + 1) == PTR_PER_DAY);
	ptr_want(ip("203.0.113.1"), t + 86400 + 1);
	ptr_expire(t + 86400 + 1);
	CHECK(next_q(t + 86400 + 1, q) > 0);

	/* the cache is bounded: more wanted addresses than slots */
	ptr_clear();
	for (i = 0; i < PTR_CACHE_MAX + 100; i++)
		ptr_want(0xc6336400u + i, t);
	{
		size_t n = 0;

		/* 100 requests found no slot; the budget stops us at 500 anyway */
		for (i = 0; i < PTR_CACHE_MAX + 100; i++) {
			time_t now = t + i * 2;

			ptr_expire(now);
			if (next_q(now, q))
				n++;
		}

		CHECK(n == PTR_PER_DAY);
		CHECK(ptr_busy());
	}
	ptr_clear();
}

static void
test_eviction(void)
{
	time_t t = 50000;
	int i;

	/* answered entries make room, the soonest-to-expire first; requests
	 * not yet answered are never evicted */
	ptr_clear();
	for (i = 0; i < PTR_PER_DAY; i++) {
		ptr_want(0xc6336400u + i, t + i * 2);
		answer(0xc6336400u + i, "n.example.com", 3600 + i, 0, t + i * 2);
	}
	for (; i < PTR_CACHE_MAX; i++)
		ptr_want(0xc6336400u + i, t + 1000);
	CHECK(ptr_count() == PTR_PER_DAY);

	ptr_want(ip("203.0.113.77"), t + 1001);		/* evicts the first answer */
	CHECK(ptr_count() == PTR_PER_DAY - 1);
	CHECK(ptr_lookup(0xc6336400u, t + 1001) == NULL);
	CHECK(ptr_lookup(0xc6336400u + 1, t + 1001) != NULL);
	CHECK(ptr_busy());

	/* everything busy: a new request is dropped, nothing breaks */
	ptr_clear();
	for (i = 0; i < PTR_CACHE_MAX + 5; i++)
		ptr_want(0xc6336400u + i, t);
	ptr_want(ip("203.0.113.78"), t);
	CHECK(ptr_count() == 0);
	ptr_clear();
}

static void
test_garbage(void)
{
	uint8_t q[PTR_QUERY_MAX], r[600];
	unsigned seed = 99;
	time_t t = 60000;
	size_t n, i, j;

	ptr_clear();
	ptr_want(ip(X), t);
	n = next_q(t, q);

	for (i = 0; i < 20000; i++) {
		size_t l = rand_r(&seed) % 120;

		for (j = 0; j < l; j++)
			r[j] = rand_r(&seed);

		if (i & 1) {		/* a plausible header */
			memcpy(r, q, n < l ? n : l);
			if (l > 3) {
				r[0] ^= 0xff;		/* not our id */
				r[2] = 0x81;
				r[3] = 0x80;
			}
		}

		ptr_handle_reply(r, l, t);
	}

	/* wrong id: the real query is still pending */
	{
		struct rr rr = { "10.2.0.192.in-addr.arpa", 12, 600, "evil.example.com" };
		size_t rn = reply(q, n, 0, &rr, 1, r);

		r[0] ^= 0xff;
		CHECK(!ptr_handle_reply(r, rn, t));
		CHECK(ptr_lookup(ip(X), t) == NULL && ptr_busy());
		r[0] ^= 0xff;
		CHECK(ptr_handle_reply(r, rn, t));
		CHECK(!strcmp(ptr_lookup(ip(X), t), "evil.example.com"));	/* a hint only */
	}

	/* an answer for another address than the question: not ours */
	ptr_clear();
	ptr_want(ip(X), t);
	n = next_q(t, q);
	{
		uint8_t q2[PTR_QUERY_MAX];
		size_t n2 = ptr_build_query(ip("192.0.2.99"), (q[0] << 8) | q[1], q2, sizeof(q2));
		struct rr rr = { "99.2.0.192.in-addr.arpa", 12, 600, "other.example.com" };
		size_t rn = reply(q2, n2, 0, &rr, 1, r);

		CHECK(!ptr_handle_reply(r, rn, t));
	}
	ptr_clear();
}

int main(void)
{
	test_query();
	test_reply();
	test_cache();
	test_negative();
	test_limits();
	test_eviction();
	test_garbage();

	printf("test_ptr: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
