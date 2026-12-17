/* SPDX-License-Identifier: ISC */
#ifndef CS_CT_H
#define CS_CT_H

#include <stdint.h>
#include <stdbool.h>

struct ct_flow {
	uint32_t src, dst;		/* original direction, IPv4, host order */
	uint8_t proto;
	uint16_t dport;			/* host order, 0 for icmp */
	uint64_t out_bytes;		/* original direction */
	uint64_t in_bytes;		/* reply direction */
	bool is_new;			/* NEW event: counts as one connection */
};

typedef void (*ct_flow_cb)(const struct ct_flow *flow);

/* subscribe to NEW and DESTROY events; every parsed flow goes to cb */
int ct_connect(int bufsize, ct_flow_cb cb);

/* dump and zero all counters (IPCTNL_MSG_CT_GET_CTRZERO) */
int ct_dump(void);
/* as ct_dump(), but every flow found counts as one connection */
int ct_dump_count(bool count_flows);

void ct_close(void);

#endif
