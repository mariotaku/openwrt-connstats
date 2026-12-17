/* SPDX-License-Identifier: ISC */
/* Host test of the DoH resolver list . */
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "connstats.h"
#include "addr.h"
#include "dohlist.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static int logged;
void cs_log_info(const char *fmt, ...) { (void)fmt; logged++; }

static uint32_t ip(const char *s)
{
	struct in_addr a;

	inet_pton(AF_INET, s, &a);
	return ntohl(a.s_addr);
}

int main(void)
{
	char buf[32];
	int i;

	/* built-in only */
	doh_reset(true);
	CHECK(doh_match(ip("1.1.1.1")));
	CHECK(doh_match(ip("94.140.15.15")));
	CHECK(!doh_match(ip("192.0.2.53")));

	/* built-in plus extras */
	logged = 0;
	CHECK(doh_add("192.0.2.53"));
	CHECK(doh_match(ip("192.0.2.53")));
	CHECK(doh_match(ip("8.8.8.8")));
	CHECK(doh_add("192.0.2.53"));		/* duplicate: accepted once */
	CHECK(doh_extra_count() == 1);
	CHECK(logged == 0);

	/* invalid entries are ignored and logged */
	CHECK(!doh_add("not-an-ip"));
	CHECK(!doh_add("256.1.1.1"));
	CHECK(!doh_add("2001:db8::1::2"));
	CHECK(!doh_add("::"));
	CHECK(!doh_add("192.0.2"));
	CHECK(!doh_add(""));
	CHECK(!doh_add("0.0.0.0"));
	CHECK(!doh_add(NULL));
	CHECK(logged == 8);
	CHECK(doh_extra_count() == 1);

	/* built-in off: only the extras */
	doh_reset(false);
	CHECK(!doh_match(ip("1.1.1.1")));
	CHECK(!doh_match(ip("192.0.2.53")));	/* reset cleared the extras */
	CHECK(doh_add("198.51.100.7"));
	CHECK(doh_match(ip("198.51.100.7")));
	CHECK(!doh_match(ip("8.8.8.8")));

	/* bounded */
	doh_reset(true);
	for (i = 0; i < DOH_MAX_EXTRA + 5; i++) {
		snprintf(buf, sizeof(buf), "203.0.113.%d", i + 1);
		CHECK(doh_add(buf) == (i < DOH_MAX_EXTRA));
	}
	CHECK(doh_extra_count() == DOH_MAX_EXTRA);
	CHECK(doh_match(ip("203.0.113.1")));
	CHECK(!doh_match(ip("203.0.113.70")));

	/* resolver names: built-in table, configured names */
	doh_reset(true);
	CHECK(!strcmp(doh_label(ip("8.8.8.8")), "dns.google"));
	CHECK(!strcmp(doh_label(ip("8.8.4.4")), "dns.google"));
	CHECK(!strcmp(doh_label(ip("1.1.1.1")), "one.one.one.one"));
	CHECK(!strcmp(doh_label(ip("1.0.0.1")), "one.one.one.one"));
	CHECK(!strcmp(doh_label(ip("9.9.9.9")), "dns.quad9.net"));
	CHECK(!strcmp(doh_label(ip("149.112.112.112")), "dns.quad9.net"));
	CHECK(!strcmp(doh_label(ip("208.67.222.222")), "resolver1.opendns.com"));
	CHECK(!strcmp(doh_label(ip("94.140.14.14")), "dns.adguard-dns.com"));
	CHECK(doh_label(ip("192.0.2.53")) == NULL);
	CHECK(doh_label(ip("10.0.0.53")) == NULL);
	CHECK(doh_label(0) == NULL);

	/* every built-in address is a DoH match with a label */
	{
		const char *all[] = { "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3",
			"1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "9.9.9.10",
			"149.112.112.10", "9.9.9.11", "149.112.112.11", "208.67.222.222",
			"208.67.220.220", "94.140.14.14", "94.140.15.15", "223.5.5.5", "223.6.6.6" };
		size_t k;

		for (k = 0; k < sizeof(all) / sizeof(all[0]); k++)
			CHECK(doh_match(ip(all[k])) && doh_label(ip(all[k])));
	}

	/* "<ip> <name>": backward compatible, a bare address has no name */
	logged = 0;
	CHECK(doh_add("192.0.2.53"));
	CHECK(doh_label(ip("192.0.2.53")) == NULL);
	CHECK(doh_add("192.0.2.54 Resolver.Example.com"));
	CHECK(!strcmp(doh_label(ip("192.0.2.54")), "resolver.example.com"));
	CHECK(doh_add("  192.0.2.55 \t dns.example.com  "));
	CHECK(!strcmp(doh_label(ip("192.0.2.55")), "dns.example.com"));
	CHECK(logged == 0);

	/* a name given later for a known address; a configured name beats the built-in */
	CHECK(doh_add("192.0.2.53 late.example.com"));
	CHECK(!strcmp(doh_label(ip("192.0.2.53")), "late.example.com"));
	CHECK(doh_extra_count() == 3);
	CHECK(doh_add("8.8.8.8 mine.example.com"));
	CHECK(!strcmp(doh_label(ip("8.8.8.8")), "mine.example.com"));
	CHECK(!strcmp(doh_label(ip("8.8.4.4")), "dns.google"));

	/* a bad name: the address is kept, the name dropped, logged */
	logged = 0;
	CHECK(doh_add("192.0.2.56 bad name here"));
	CHECK(doh_match(ip("192.0.2.56")) && doh_label(ip("192.0.2.56")) == NULL);
	CHECK(doh_add("192.0.2.57 b\x01d.example.com"));
	CHECK(doh_label(ip("192.0.2.57")) == NULL);
	CHECK(doh_add("192.0.2.58 .leading.example.com"));
	CHECK(doh_label(ip("192.0.2.58")) == NULL);
	{
		char longn[100];

		memset(longn, 'a', sizeof(longn));
		memcpy(longn, "192.0.2.59 ", 11);
		longn[99] = 0;
		CHECK(doh_add(longn) && doh_label(ip("192.0.2.59")) == NULL);
	}
	CHECK(logged == 4);

	/* built-in off: only configured names */
	doh_reset(false);
	CHECK(doh_label(ip("8.8.8.8")) == NULL);
	CHECK(doh_add("192.0.2.60 only.example.com"));
	CHECK(!strcmp(doh_label(ip("192.0.2.60")), "only.example.com"));
	CHECK(doh_label(ip("1.1.1.1")) == NULL);

	/* IPv6: the built-in list, with names, and configured entries */
	{
		static const struct { const char *ip, *name; } v6[] = {
			{ "2001:4860:4860::8888", "dns.google" },
			{ "2001:4860:4860::8844", "dns.google" },
			{ "2606:4700:4700::1111", "one.one.one.one" },
			{ "2606:4700:4700::1001", "one.one.one.one" },
			{ "2606:4700:4700::1112", "security.cloudflare-dns.com" },
			{ "2606:4700:4700::1002", "security.cloudflare-dns.com" },
			{ "2606:4700:4700::1113", "family.cloudflare-dns.com" },
			{ "2606:4700:4700::1003", "family.cloudflare-dns.com" },
			{ "2620:fe::fe", "dns.quad9.net" },
			{ "2620:fe::9", "dns.quad9.net" },
			{ "2620:fe::10", "dns10.quad9.net" },
			{ "2620:fe::11", "dns11.quad9.net" },
			{ "2620:119:35::35", "resolver1.opendns.com" },
			{ "2620:119:53::53", "resolver2.opendns.com" },
			{ "2a10:50c0::ad1:ff", "dns.adguard-dns.com" },
			{ "2a10:50c0::ad2:ff", "dns.adguard-dns.com" },
			{ "2400:3200::1", "dns.alidns.com" },
			{ "2400:3200:baba::1", "dns.alidns.com" },
		};
		size_t k;
		struct cs_addr a;

		doh_reset(true);
		for (k = 0; k < sizeof(v6) / sizeof(v6[0]); k++) {
			CHECK(addr_parse(v6[k].ip, &a) && !addr_is4(&a));
			CHECK(doh_match_addr(a.b));
			CHECK(doh_label_addr(a.b) && !strcmp(doh_label_addr(a.b), v6[k].name));
		}

		/* near misses are not resolvers */
		CHECK(addr_parse("2001:4860:4860::8889", &a) && !doh_match_addr(a.b));
		CHECK(addr_parse("2001:db8::1", &a) && !doh_match_addr(a.b) && !doh_label_addr(a.b));
		CHECK(addr_parse("2606:4700:4700::1110", &a) && !doh_match_addr(a.b));

		/* v4-mapped is the v4 resolver, not a v6 one */
		CHECK(addr_parse("::ffff:8.8.8.8", &a) && doh_match_addr(a.b));

		/* built-in off: none of them */
		doh_reset(false);
		CHECK(addr_parse("2001:4860:4860::8888", &a) && !doh_match_addr(a.b));

		/* configured IPv6 entries, with and without a name; a name overrides the built-in */
		doh_reset(true);
		logged = 0;
		CHECK(doh_add("2001:db8::53"));
		CHECK(doh_add("2001:db8::54 dns6.example.com"));
		CHECK(doh_add("  2001:4860:4860::8888 mine6.example.com"));
		CHECK(logged == 0 && doh_extra_count() == 3);
		CHECK(addr_parse("2001:db8::53", &a) && doh_match_addr(a.b) && doh_label_addr(a.b) == NULL);
		CHECK(addr_parse("2001:db8::54", &a) && !strcmp(doh_label_addr(a.b), "dns6.example.com"));
		CHECK(addr_parse("2001:4860:4860::8888", &a) && !strcmp(doh_label_addr(a.b), "mine6.example.com"));
		CHECK(addr_parse("2001:4860:4860::8844", &a) && !strcmp(doh_label_addr(a.b), "dns.google"));
		CHECK(doh_add("2001:db8::53"));		/* duplicate */
		CHECK(doh_extra_count() == 3);
	}

	printf("test_doh: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
