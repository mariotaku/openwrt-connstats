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
	CHECK(!doh_add("192.0.2.1 "));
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

	printf("test_doh: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
