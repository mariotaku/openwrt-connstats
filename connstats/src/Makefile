# Used both by the OpenWrt package (CC/CFLAGS/LDFLAGS come from the build
# system) and on the host for `make test`.

CC ?= cc
HOSTCC ?= gcc
CFLAGS ?= -O2
WARN = -Wall -Wextra
STD = -std=gnu99 -D_GNU_SOURCE

OBJS = main.o ct.o flow.o flowset.o neigh.o dnsparse.o dnsmap.o learn.o pkt.o nflog.o store.o seen.o ident.o dohlist.o label.o tls.o sni.o ptr.o ptr_io.o history.o ubus.o

all: connstats

connstats: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) -lubus -lubox -luci -lnl-tiny -lz

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $(STD) $(WARN) -c -o $@ $<

# Host-side unit tests (host gcc, no cross libs): DNS reply parser and tables.
test: test_dnsparse test_store test_seen test_ident test_doh test_flowset test_flow test_sni test_label test_ptr test_pkt test_learn
	./test_dnsparse
	./test_store
	./test_seen
	./test_ident
	./test_doh
	./test_flowset
	./test_flow
	./test_sni
	./test_label
	./test_ptr
	./test_pkt
	./test_learn

test_store: test_store.c store.c seen.c history.c store.h seen.h history.h connstats.h dnsmap.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_store.c store.c seen.c history.c -lz

test_seen: test_seen.c seen.c store.c seen.h store.h connstats.h dnsmap.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_seen.c seen.c store.c -lz

test_ident: test_ident.c ident.c store.c seen.c ident.h store.h seen.h connstats.h neigh.h dnsmap.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_ident.c ident.c store.c seen.c -lz

test_doh: test_doh.c dohlist.c ident.c dohlist.h ident.h connstats.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_doh.c dohlist.c

test_flowset: test_flowset.c flowset.c flowset.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_flowset.c flowset.c

test_flow: test_flow.c flow.c ident.c store.c seen.c flowset.c label.c dnsmap.c dohlist.c flow.h ident.h store.h seen.h flowset.h neigh.h connstats.h addr.h ct.h label.h dnsmap.h dohlist.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -Itestinc -o $@ test_flow.c flow.c ident.c store.c seen.c flowset.c label.c dnsmap.c dohlist.c -lz

test_sni: test_sni.c tls.c sni.c pkt.c tls.h sni.h pkt.h addr.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_sni.c tls.c sni.c pkt.c

test_pkt: test_pkt.c pkt.c pkt.h addr.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_pkt.c pkt.c

# the packet readers' side of nflog.c: DNS names and server names into the maps and the rows
test_learn: test_learn.c learn.c label.c dnsmap.c dnsparse.c dohlist.c store.c seen.c pkt.c sni.c tls.c learn.h label.h dnsmap.h store.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -Itestinc -o $@ test_learn.c learn.c label.c dnsmap.c dnsparse.c dohlist.c store.c seen.c pkt.c sni.c tls.c -lz

# dnsmap.c needs <libubox/list.h>: testinc has a stand-in for the host
test_label: test_label.c label.c dnsmap.c dohlist.c store.c seen.c label.h dnsmap.h dohlist.h connstats.h addr.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -Itestinc -o $@ test_label.c label.c dnsmap.c dohlist.c store.c seen.c -lz

test_ptr: test_ptr.c ptr.c dnsparse.c ptr.h dnsparse.h addr.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_ptr.c ptr.c dnsparse.c

test_dnsparse: test_dnsparse.c dnsparse.c dnsparse.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_dnsparse.c dnsparse.c



clean:
	rm -f connstats test_dnsparse test_store test_seen test_ident test_doh test_flowset test_flow test_sni test_label test_ptr test_pkt test_learn *.o

.PHONY: all test clean
