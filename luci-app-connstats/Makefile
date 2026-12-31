# SPDX-License-Identifier: ISC
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI app for connstats (per-device connection statistics)
LUCI_DEPENDS:=+luci-base +connstats

PKG_LICENSE:=ISC
PKG_MAINTAINER:=Mariotaku <git@mariotaku.me>

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
