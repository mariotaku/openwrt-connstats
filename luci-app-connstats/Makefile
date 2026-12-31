# SPDX-License-Identifier: ISC
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI app for connstats (per-device connection statistics)
LUCI_DEPENDS:=+luci-base +connstats
LUCI_MAINTAINER:=Mariotaku <git@mariotaku.me>
LUCI_URL:=https://github.com/mariotaku/openwrt-connstats

PKG_LICENSE:=ISC

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
