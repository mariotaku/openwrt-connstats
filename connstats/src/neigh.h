/* SPDX-License-Identifier: ISC */
#ifndef CS_NEIGH_H
#define CS_NEIGH_H

#include <stdint.h>
#include <stddef.h>

/* Re-dump the kernel IPv4 neighbour table if the cached copy is at least
 * `min_age` seconds old (0: always). The table is cached whole. */
void neigh_poll(int min_age);

/* incremented by every re-dump */
unsigned int neigh_generation(void);

size_t neigh_count(void);
void neigh_foreach(void (*cb)(uint32_t ip, const uint8_t mac[6], void *arg), void *arg);

/* Neighbours in a state that shows the device is there (REACHABLE, STALE,
 * DELAY, PROBE; not FAILED, INCOMPLETE, NOARP), with the age in seconds of
 * their last confirmation or update. Only entries whose cache info the kernel
 * sent are listed. */
void neigh_foreach_live(void (*cb)(uint32_t ip, const uint8_t mac[6], unsigned int age, void *arg), void *arg);

#endif
