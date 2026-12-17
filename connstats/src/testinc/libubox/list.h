/* SPDX-License-Identifier: ISC */
/* Host-test stand-in for the few <libubox/list.h> macros dnsmap.c uses, so
 * that `make test` needs no cross libraries. The target build uses the real
 * header. */
#ifndef TEST_LIBUBOX_LIST_H
#define TEST_LIBUBOX_LIST_H

#include <stddef.h>

struct list_head {
	struct list_head *next, *prev;
};

#define list_entry(p, T, m) ((T *)((char *)(p) - offsetof(T, m)))
#define list_first_entry(p, T, m) list_entry((p)->next, T, m)
#define list_last_entry(p, T, m) list_entry((p)->prev, T, m)

static inline void INIT_LIST_HEAD(struct list_head *l) { l->next = l->prev = l; }
static inline int list_empty(const struct list_head *h) { return h->next == h; }

static inline void
list_add(struct list_head *n, struct list_head *h)
{
	n->next = h->next;
	n->prev = h;
	h->next->prev = n;
	h->next = n;
}

static inline void
list_del(struct list_head *e)
{
	e->next->prev = e->prev;
	e->prev->next = e->next;
}

static inline void
list_move(struct list_head *e, struct list_head *h)
{
	list_del(e);
	list_add(e, h);
}

#endif
