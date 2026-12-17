# Used both by the OpenWrt package (CC/CFLAGS/LDFLAGS come from the build
# system) and on the host for `make test`.

CC ?= cc
HOSTCC ?= gcc
CFLAGS ?= -O2
WARN = -Wall -Wextra
STD = -std=gnu99 -D_GNU_SOURCE

OBJS = main.o ct.o flowset.o neigh.o dnsparse.o dnsmap.o nflog.o store.o ident.o dohlist.o history.o ubus.o

all: connstats

connstats: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) -lubus -lubox -luci -lnl-tiny -lz

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $(STD) $(WARN) -c -o $@ $<

# Host-side unit tests (host gcc, no cross libs): DNS reply parser and tables.
test: test_dnsparse test_store test_ident test_doh test_flowset
	./test_dnsparse
	./test_store
	./test_ident
	./test_doh
	./test_flowset

test_store: test_store.c store.c history.c store.h history.h connstats.h dnsmap.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_store.c store.c history.c -lz

test_ident: test_ident.c ident.c store.c ident.h store.h connstats.h neigh.h dnsmap.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_ident.c ident.c store.c -lz

test_doh: test_doh.c dohlist.c ident.c dohlist.h ident.h connstats.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_doh.c dohlist.c

test_flowset: test_flowset.c flowset.c flowset.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_flowset.c flowset.c

test_dnsparse: test_dnsparse.c dnsparse.c dnsparse.h
	$(HOSTCC) -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		$(STD) $(WARN) -o $@ test_dnsparse.c dnsparse.c



clean:
	rm -f connstats test_dnsparse test_store test_ident test_doh test_flowset *.o

.PHONY: all test clean
