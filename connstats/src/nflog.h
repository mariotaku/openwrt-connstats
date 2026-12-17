/* SPDX-License-Identifier: ISC */
#ifndef CS_NFLOG_H
#define CS_NFLOG_H

/* Subscribe to an NFLOG group with a plain nfnetlink socket and feed DNS
 * replies into the name map. */
int nflog_open(int group, int snaplen);
void nflog_close(void);

/* The second group: first packets of client TLS streams, for the server name
 * (SNI). snaplen must cover a full segment. */
int nflog_sni_open(int group, int snaplen);
void nflog_sni_close(void);

#endif
