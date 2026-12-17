/* SPDX-License-Identifier: ISC */
#ifndef CS_PTR_IO_H
#define CS_PTR_IO_H

#include <stdint.h>

/* The non-blocking UDP socket to the router's own resolver (127.0.0.1:53)
 * and the one-second timer that paces the queries of ptr.c. */
int ptr_io_open(void);
void ptr_io_close(void);

/* ask for the reverse name of ip (host order); no-op while closed */
void ptr_io_want(uint32_t ip);

#endif
