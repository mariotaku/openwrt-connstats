/* SPDX-License-Identifier: ISC */
/* Host test of the DoH resolver list . */
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "connstats.h"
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
	CHECK(!doh_add("2001:db8::1"));
	CHECK(!doh_add("192.0.2"));
	CHECK(!doh_add(""));
	CHECK(!doh_add("0.0.0.0"));
	CHECK(!doh_add(NULL));
	CHECK(logged == 7);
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

	printf("test_doh: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
