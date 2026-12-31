# SPDX-License-Identifier: ISC
include $(TOPDIR)/rules.mk

PKG_NAME:=connstats
PKG_VERSION:=0.1.0
PKG_RELEASE:=18

PKG_LICENSE:=ISC BSD-2-Clause
PKG_MAINTAINER:=Mariotaku <git@mariotaku.me>

include $(INCLUDE_DIR)/package.mk

define Package/connstats
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Per-device outbound connection statistics
  URL:=https://github.com/mariotaku/openwrt-connstats
  DEPENDS:=+libubox +libubus +libuci +libnl-tiny +zlib +kmod-nf-conntrack-netlink \
	+kmod-nfnetlink-log +firewall4
  # connstats zeroes the conntrack byte counters on every read (as nlbwmon
  # does), so two such consumers would each see only part of the traffic
  CONFLICTS:=nlbwmon
endef

define Package/connstats/description
  Records, for each LAN device, the destination hostname, port, connection
  count, bytes in/out and first/last seen. Conntrack engine derived from
  nlbwmon; destination names come from DNS replies copied through NFLOG.
  Exposes the "connstats" ubus object.
endef

define Package/connstats/conffiles
/etc/config/connstats
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/*.c ./src/*.h ./src/Makefile $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) \
		$(TARGET_CONFIGURE_OPTS) \
		CFLAGS="$(TARGET_CFLAGS) -Os" \
		CPPFLAGS="$(TARGET_CPPFLAGS) -I$(STAGING_DIR)/usr/include/libnl-tiny" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		connstats
endef

define Package/connstats/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/connstats $(1)/usr/sbin/connstats
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/connstats.init $(1)/etc/init.d/connstats
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/connstats.config $(1)/etc/config/connstats
	$(INSTALL_DIR) $(1)/etc/sysctl.d
	$(INSTALL_DATA) ./files/connstats.sysctl $(1)/etc/sysctl.d/12-connstats.conf
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/forward
	$(LN) /tmp/connstats/nft/forward.nft $(1)/usr/share/nftables.d/chain-pre/forward/10-connstats.nft
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/output
	$(LN) /tmp/connstats/nft/output.nft $(1)/usr/share/nftables.d/chain-pre/output/10-connstats.nft
endef

$(eval $(call BuildPackage,connstats))
