include $(TOPDIR)/rules.mk

PKG_VERSION:=1.0.0
PKG_RELEASE:=2
PKG_LICENSE:=MIT
PKG_MAINTAINER:=ca-lun

LUCI_TITLE:=LuCI Support for Bemfa Cloud Wake-on-LAN
LUCI_DEPENDS:=+luci-base +bemfa-wol
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
