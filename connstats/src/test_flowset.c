/* SPDX-License-Identifier: ISC */
/* Host test of the counted-flow set: a flow that had no NEW event is counted
 * once, a flow that had one is not counted twice. */
#include <stdio.h>
#include <stdlib.h>

#include "flowset.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* one complete dump listing `n` flow ids, each with bytes; returns the
 * connections it added */
static unsigned dump(const uint32_t *ids, int n, bool bytes)
{
	unsigned c = 0;
	int i;

	flowset_dump_begin();
	for (i = 0; i < n; i++)
		c += flowset_event(FLOW_DUMP, ids[i], bytes);
	flowset_dump_end(true);

	return c;
}

static void test_preexisting(void)
{
	const uint32_t ids[] = { 100, 101, 102 };
	int i;

	flowset_clear();

	/* open before the daemon started, no NEW: counted once, not again */
	CHECK(dump(ids, 3, true) == 3);
	for (i = 0; i < 5; i++)
		CHECK(dump(ids, 3, true) == 0);
	CHECK(flowset_count() == 3);

	/* an idle dump keeps it known: traffic after idleness is not a new flow */
	CHECK(dump(ids, 3, false) == 0);
	CHECK(dump(ids, 3, true) == 0);

	/* its DESTROY with the last bytes adds nothing, and frees the entry */
	CHECK(flowset_event(FLOW_DESTROY, 100, true) == 0);
	CHECK(flowset_count() == 2);
}

static void test_new_event(void)
{
	const uint32_t ids[] = { 200 };

	flowset_clear();

	CHECK(flowset_event(FLOW_NEW, 200, false) == 1);
	CHECK(dump(ids, 1, true) == 0);		/* NEW counted it already */
	CHECK(dump(ids, 1, true) == 0);
	CHECK(flowset_event(FLOW_DESTROY, 200, true) == 0);
	CHECK(flowset_count() == 0);

	/* NEW, DESTROY between dumps, then the id is reused by a later flow */
	CHECK(flowset_event(FLOW_NEW, 201, false) == 1);
	CHECK(flowset_event(FLOW_DESTROY, 201, true) == 0);
	CHECK(flowset_event(FLOW_NEW, 201, false) == 1);
	CHECK(dump(ids, 0, true) == 0);		/* complete dump without it: gone */
	CHECK(flowset_count() == 0);
}

static void test_idle_unknown_and_lost_new(void)
{
	const uint32_t ids[] = { 300 };

	flowset_clear();

	/* an unknown flow with no bytes waits for its first bytes */
	CHECK(dump(ids, 1, false) == 0);
	CHECK(flowset_count() == 0);
	CHECK(dump(ids, 1, true) == 1);
	CHECK(dump(ids, 1, true) == 0);

	/* DESTROY of a flow never seen: counted if it carried bytes */
	CHECK(flowset_event(FLOW_DESTROY, 301, true) == 1);
	CHECK(flowset_event(FLOW_DESTROY, 302, false) == 0);

	/* a failed dump sweeps nothing */
	flowset_dump_begin();
	flowset_dump_end(false);
	CHECK(flowset_count() == 1);
}

static void test_adopt_and_clear(void)
{
	const uint32_t ids[] = { 400, 401 };

	flowset_clear();

	/* first dump after a restart with saved state: remembered, not counted */
	flowset_adopt(true);
	CHECK(dump(ids, 2, true) == 0);
	flowset_adopt(false);
	CHECK(dump(ids, 2, true) == 0);
	CHECK(flowset_count() == 2);

	/* a reset: live flows count once more */
	flowset_clear();
	CHECK(dump(ids, 2, true) == 2);
	CHECK(dump(ids, 2, true) == 0);
}

/* random NEW / DUMP / DESTROY against a plain array model */
static void test_random(void)
{
	enum { N = 3000 };
	static uint8_t live[N];			/* in the set */
	unsigned s = 12345;
	int i, k;

	flowset_clear();

	for (i = 0; i < 200000; i++) {
		uint32_t id;

		s = s * 1103515245u + 12345u;
		id = (s >> 8) % N;
		k = (s >> 4) % 3;

		if (k == 0) {
			CHECK(flowset_event(FLOW_NEW, id, false) == 1);
			live[id] = 1;
		}
		else if (k == 1) {
			unsigned c = flowset_event(FLOW_DESTROY, id, true);

			CHECK(c == (live[id] ? 0u : 1u));
			live[id] = 0;
		}
		else {
			unsigned c = flowset_event(FLOW_DUMP, id, true);

			CHECK(c == (live[id] ? 0u : 1u));
			live[id] = 1;
		}
	}

	{
		size_t n = 0;

		for (i = 0; i < N; i++)
			n += live[i];
		CHECK(flowset_count() == n);
	}

	/* a complete dump listing only the even ids sweeps the odd ones */
	flowset_dump_begin();
	for (i = 0; i < N; i += 2)
		CHECK(flowset_event(FLOW_DUMP, i, true) == (live[i] ? 0u : 1u));
	flowset_dump_end(true);
	/* even ids are known, odd ones were swept and count again */
	for (i = 0; i < N; i++)
		CHECK(flowset_event(FLOW_DUMP, i, true) == ((i & 1) ? 1u : 0u));
	flowset_clear();
}

static void test_cap(void)
{
	uint32_t i;
	unsigned c = 0;

	flowset_clear();

	for (i = 1; i <= FLOWSET_MAX + 100; i++)
		c += flowset_event(FLOW_DUMP, i, true);

	/* what does not fit is not counted (it could not be remembered) */
	CHECK(c == FLOWSET_MAX);
	CHECK(flowset_count() == FLOWSET_MAX);
	CHECK(flowset_mem() <= 100 * 1024);
	flowset_clear();
}

int main(void)
{
	test_preexisting();
	test_new_event();
	test_idle_unknown_and_lost_new();
	test_adopt_and_clear();
	test_random();
	test_cap();

	printf("flowset: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
