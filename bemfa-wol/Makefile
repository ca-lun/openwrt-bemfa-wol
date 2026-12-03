include $(TOPDIR)/rules.mk

PKG_NAME:=bemfa-wol
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_MAINTAINER:=ca-lun

PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/bemfa-wol
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Lightweight Bemfa Cloud + Wake-on-LAN daemon
  URL:=https://github.com/ca-lun/openwrt-bemfa-wol
  DEPENDS:=+libopenssl +ca-bundle
endef

define Package/bemfa-wol/description
  Ultra-lightweight native C daemon bridging Bemfa Cloud (MQTT over TLS 9503,
  plain MQTT 9501, and Bemfa TCP 8344) with local Wake-on-LAN (L3 UDP broadcast
  and L2 raw Ethernet) and automatic device presence detection / status sync.
endef

define Package/bemfa-wol/conffiles
/etc/config/bemfa-wol
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) -Wall -Wextra" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		LDLIBS="-lssl -lcrypto"
endef

define Package/bemfa-wol/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bemfa-wol $(1)/usr/bin/bemfa-wol

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/bemfa-wol.config $(1)/etc/config/bemfa-wol

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/bemfa-wol.init $(1)/etc/init.d/bemfa-wol
endef

$(eval $(call BuildPackage,bemfa-wol))
