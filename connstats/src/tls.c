/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Adapted for connstats from sniproxy's src/tls.c:
 *
 * Copyright (c) 2011 and 2012, Dustin Lundquist <dustin@null-ptr.net>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * This is a minimal TLS implementation intended only to parse the server name
 * extension of a ClientHello. Changes from the original: no allocation (the
 * name goes to a caller buffer), every length is checked against the bytes
 * that remain before it is used (the original adds first and checks later),
 * the host name is validated and lower cased, and the record length is capped.
 */

#include <stdbool.h>
#include <string.h>

#include "tls.h"

#define TLS_HEADER_LEN		5
#define TLS_HANDSHAKE		0x16
#define TLS_CLIENT_HELLO	0x01
#define TLS_MAX_RECORD		16384

static int
parse_server_name(const uint8_t *d, size_t len, char *out, size_t outsz)
{
	size_t list, pos = 2;

	if (len < 2)
		return TLS_INVALID;

	list = ((size_t)d[0] << 8) | d[1];
	if (list > len - 2)
		return TLS_INVALID;

	list += 2;	/* end of the list, from the start of d */

	while (list - pos >= 3) {
		size_t nlen = ((size_t)d[pos + 1] << 8) | d[pos + 2];
		const uint8_t *n = d + pos + 3;
		size_t i;

		if (nlen > list - pos - 3)
			return TLS_INVALID;

		if (d[pos] == 0x00) {		/* host_name */
			bool alpha = false;

			if (!nlen || nlen > TLS_SNI_MAX - 1 || nlen >= outsz)
				return TLS_INVALID;

			for (i = 0; i < nlen; i++) {
				uint8_t c = n[i];

				if (c >= 'A' && c <= 'Z')
					c += 'a' - 'A';

				if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
				      c == '-' || c == '.' || c == '_'))
					return TLS_INVALID;

				if (!((c >= '0' && c <= '9') || c == '.'))
					alpha = true;

				out[i] = c;
			}

			/* a literal address is no server name (RFC 6066), and a label
			 * that looks like one would pass for an unnamed row */
			if (!alpha)
				return TLS_INVALID;

			/* a trailing dot is legal in a name, not worth keeping */
			if (out[nlen - 1] == '.')
				nlen--;

			if (!nlen || out[0] == '.')
				return TLS_INVALID;

			out[nlen] = 0;
			return (int)nlen;
		}

		pos += 3 + nlen;
	}

	return pos == list ? TLS_NO_SNI : TLS_INVALID;
}

static int
parse_extensions(const uint8_t *d, size_t len, char *out, size_t outsz)
{
	size_t pos = 0;

	while (len - pos >= 4) {
		size_t elen = ((size_t)d[pos + 2] << 8) | d[pos + 3];

		if (elen > len - pos - 4)
			return TLS_INVALID;

		if (d[pos] == 0x00 && d[pos + 1] == 0x00)
			return parse_server_name(d + pos + 4, elen, out, outsz);

		pos += 4 + elen;
	}

	return pos == len ? TLS_NO_SNI : TLS_INVALID;
}

int
tls_parse_sni(const uint8_t *data, size_t data_len, char *out, size_t outsz)
{
	size_t rec, end, pos, len, hlen;

	if (!out || outsz < TLS_SNI_MAX + 1)
		return TLS_INVALID;

	out[0] = 0;

	if (!data || data_len < TLS_HEADER_LEN)
		return TLS_INCOMPLETE;

	/* SSL 2.0 compatible hello: cannot carry SNI (RFC 5246, E.2) */
	if ((data[0] & 0x80) && data[2] == 1)
		return TLS_NO_SNI;

	if (data[0] != TLS_HANDSHAKE)
		return TLS_INVALID;

	if (data[1] < 3)
		return TLS_NO_SNI;

	rec = ((size_t)data[3] << 8) | data[4];
	if (rec < 4 || rec > TLS_MAX_RECORD)
		return TLS_INVALID;

	end = TLS_HEADER_LEN + rec;
	if (data_len < end)
		return TLS_INCOMPLETE;

	/* handshake header: type, 24 bit length; the hello must fit this record */
	if (data[TLS_HEADER_LEN] != TLS_CLIENT_HELLO)
		return TLS_INVALID;

	hlen = ((size_t)data[6] << 16) | ((size_t)data[7] << 8) | data[8];
	if (hlen > rec - 4)
		return TLS_INVALID;

	end = TLS_HEADER_LEN + 4 + hlen;

	/* version (2) + random (32) */
	pos = TLS_HEADER_LEN + 4 + 34;
	if (pos > end)
		return TLS_INVALID;

	/* session id */
	if (end - pos < 1)
		return TLS_INVALID;
	len = data[pos++];
	if (len > end - pos)
		return TLS_INVALID;
	pos += len;

	/* cipher suites */
	if (end - pos < 2)
		return TLS_INVALID;
	len = ((size_t)data[pos] << 8) | data[pos + 1];
	pos += 2;
	if (len > end - pos)
		return TLS_INVALID;
	pos += len;

	/* compression methods */
	if (end - pos < 1)
		return TLS_INVALID;
	len = data[pos++];
	if (len > end - pos)
		return TLS_INVALID;
	pos += len;

	/* extensions, absent in old hellos */
	if (pos == end)
		return TLS_NO_SNI;

	if (end - pos < 2)
		return TLS_INVALID;
	len = ((size_t)data[pos] << 8) | data[pos + 1];
	pos += 2;
	if (len > end - pos)
		return TLS_INVALID;

	return parse_extensions(data + pos, len, out, outsz);
}
