/* SPDX-License-Identifier: ISC */
#ifndef CS_CT_H
#define CS_CT_H

#include <stdint.h>
#include <stdbool.h>

#include "addr.h"
#include "flowset.h"

struct ct_flow {
	struct cs_addr src, dst;	/* original direction, IPv4 as v4-mapped */
	bool v6;			/* the flow is IPv6 (src, dst are not v4-mapped) */
	uint8_t proto;
	uint16_t dport;			/* host order, 0 for icmp */
	uint64_t out_bytes;		/* original direction */
	uint64_t in_bytes;		/* reply direction */
	uint32_t id;			/* conntrack id (CTA_ID), 0 if absent */
	enum flow_kind kind;		/* NEW, DESTROY or counter dump */
};

typedef void (*ct_flow_cb)(const struct ct_flow *flow);

/* subscribe to NEW and DESTROY events; every parsed flow goes to cb */
int ct_connect(int bufsize, ct_flow_cb cb);

/* dump and zero all counters (IPCTNL_MSG_CT_GET_CTRZERO) */
int ct_dump(void);

void ct_close(void);

#endif
