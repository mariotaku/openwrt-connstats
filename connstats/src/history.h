/* SPDX-License-Identifier: ISC */
#ifndef CS_HISTORY_H
#define CS_HISTORY_H

#include "store.h"

/* YYYYMMDD of the local day `back` days ago (0 = today) */
void history_day(int back, char *buf /* 9 bytes */);

/* write `t` as the file of `day`, then drop files beyond history_days */
int history_write(const struct table *t, const char *day);
void history_prune(void);

/* merge today-1 .. today-(days-1) into dst, one file at a time */
int history_merge(struct table *dst, int days);

/* milliseconds until the next local midnight (plus one second) */
long history_ms_to_midnight(void);

#endif
