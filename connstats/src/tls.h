/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef CS_TLS_H
#define CS_TLS_H

#include <stdint.h>
#include <stddef.h>

#define TLS_SNI_MAX 254		/* longest host name kept, plus the NUL */

#define TLS_INCOMPLETE	(-1)	/* more bytes of the record are needed */
#define TLS_NO_SNI	(-2)	/* a valid hello without a host_name */
#define TLS_INVALID	(-5)	/* not a (usable) TLS client hello */

/*
 * Find the server_name (SNI) in the first TLS record of a client's TCP stream.
 * `data` is the TCP payload, which may be cut anywhere. On success the name is
 * written lower case and NUL terminated to `out` (outsz >= TLS_SNI_MAX + 1) and its
 * length (> 0) is returned. Otherwise one of the negative codes above. The
 * input is untrusted: every length field is checked against what is there.
 */
int tls_parse_sni(const uint8_t *data, size_t len, char *out, size_t outsz);

#endif
