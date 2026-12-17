/* SPDX-License-Identifier: ISC */
#ifndef CS_FLOW_H
#define CS_FLOW_H

#include "ct.h"

/*
 * What happens to one conntrack flow (NEW or DESTROY event, or a counter
 * dump entry), IPv4 or IPv6: is it a LAN device's outbound flow, which
 * device, and which row it is counted in. The router's own flows, flows
 * started from outside and flows to local or private destinations are
 * dropped.
 *
 * An IPv4 flow is LAN when its source is in a LAN subnet. An IPv6 flow is LAN
 * when its source is a neighbour (neighbour table, see neigh.h) on a LAN
 * interface: the LAN may use addresses out of the WAN's prefix (RA, DHCPv6
 * and NDP in relay mode), so the prefix says nothing.
 */
void flow_event(const struct ct_flow *f);

/* a destination worth counting: global unicast (2000::/3) that is neither one
 * of the router's own addresses nor a LAN neighbour */
bool flow_remote6(const uint8_t ip[16]);

#endif
