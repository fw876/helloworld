# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=netbird
PKG_VERSION:=0.86.1
PKG_RELEASE:=1

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=https://codeload.github.com/netbirdio/netbird/tar.gz/v$(PKG_VERSION)?
PKG_HASH:=86c480dff8c23c5cf39f7341a8cf8871ac9ec0fe953b8f470ec8cdb250598741

PKG_LICENSE:=BSD-3-Clause
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16
PKG_CONFIG_DEPENDS:=CONFIG_PACKAGE_netbird CONFIG_PACKAGE_netbird-server

GO_PKG:=github.com/netbirdio/netbird
GO_PKG_BUILD_PKG:=$(if $(CONFIG_PACKAGE_netbird)$(DEVELOPER),$(GO_PKG)/client)
GO_PKG_LDFLAGS_X:=$(GO_PKG)/version.version=$(PKG_VERSION)
# Files required by go:embed in the client and combined server.
GO_PKG_INSTALL_EXTRA:=client/internal/templates/ util/embeddedroots/ client/internal/updater/reposign/certs/
ifneq ($(CONFIG_PACKAGE_netbird-server)$(DEVELOPER),)
  GO_PKG_BUILD_PKG+=$(GO_PKG)/combined
  GO_PKG_INSTALL_EXTRA+=idp/dex/web/ management/internals/modules/mcpapi/templates/ shared/management/http/apiv1alpha1/bundle.yaml
endif

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

ifneq ($(CONFIG_PACKAGE_netbird-server)$(DEVELOPER),)
  ACME_VERSION:=3.1.8
  ACME_SOURCE:=acme.sh-$(ACME_VERSION).tar.gz
  ACME_PROVIDERS:=ali aws cf desec dp gandi_livedns gd porkbun
  define Download/netbird-acme
    FILE:=$(ACME_SOURCE)
    URL:=https://codeload.github.com/acmesh-official/acme.sh/tar.gz/refs/tags/$(ACME_VERSION)?
    HASH:=86aaff8ad8b4fd1c93a3fd376d2f7a90640d904fd84ccb28fdb60bdd72a1a3a7
  endef
  $(eval $(call Download,netbird-acme))
endif

define Package/netbird/Default
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  URL:=https://netbird.io/
  DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle +libgcc +netbird-firewall
endef

define Package/netbird-firewall
  SECTION:=net
  CATEGORY:=Network
  TITLE:=NetBird firewall integration
  LICENSE:=GPL-2.0-only
  PKGARCH:=all
  HIDDEN:=1
  DEPENDS:=+flock
endef

define Package/netbird-firewall/install
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./files/netbird-firewall.sh $(1)/usr/libexec/netbird-firewall
endef

define Package/netbird
  $(call Package/netbird/Default)
  TITLE:=NetBird WireGuard mesh VPN client
  DEPENDS+=+kmod-wireguard +kmod-tun +ip
endef

define Package/netbird/description
  NetBird client and daemon for joining a managed or self-hosted
  WireGuard mesh network.
endef

define Package/netbird/conffiles
/etc/config/netbird
/root/.config/netbird/
endef

define Package/netbird/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/libexec $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/client $(1)/usr/bin/netbird
	$(INSTALL_BIN) ./files/netbird-lan.sh $(1)/usr/libexec/netbird-lan
	$(INSTALL_BIN) ./files/netbird.init $(1)/etc/init.d/netbird
	$(INSTALL_CONF) ./files/netbird.config $(1)/etc/config/netbird
endef

define Package/netbird-server
  $(call Package/netbird/Default)
  TITLE:=NetBird self-hosted management, signal and relay server
  LICENSE:=AGPL-3.0-only GPL-3.0-only
  LICENSE_FILES:=combined/LICENSE
  DEPENDS+=+curl +jsonfilter +openssl-util +coreutils-timeout +ucode +ucode-mod-uci
endef

define Package/netbird-server/description
  Run a private NetBird network on the router using the combined server
  with an embedded identity provider and SQLite storage.
endef

define Package/netbird-server/conffiles
/etc/config/netbird_server
/etc/netbird-server/
endef

define Package/netbird-server/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/libexec $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/combined $(1)/usr/bin/netbird-server
	$(INSTALL_BIN) ./files/netbird-server.init $(1)/etc/init.d/netbird-server
	$(INSTALL_CONF) ./files/netbird-server.config $(1)/etc/config/netbird_server
	$(INSTALL_BIN) ./files/netbird-server.sh $(1)/usr/libexec/netbird-server
	$(INSTALL_BIN) ./files/netbird-cert.sh $(1)/usr/libexec/netbird-cert
	$(INSTALL_DIR) $(1)/usr/libexec/netbird-acme/dnsapi
	tar -xzf $(DL_DIR)/$(ACME_SOURCE) -C $(1)/usr/libexec/netbird-acme --strip-components=1 \
		acme.sh-$(ACME_VERSION)/acme.sh \
		$(foreach api,$(ACME_PROVIDERS),acme.sh-$(ACME_VERSION)/dnsapi/dns_$(api).sh)
	$(INSTALL_BIN) ./files/ddns.uc $(1)/usr/libexec/netbird-acme/ddns
	$(INSTALL_DATA) ./files/dns_netbird.sh $(1)/usr/libexec/netbird-acme/dnsapi/dns_netbird.sh
endef

$(eval $(call BuildPackage,netbird-firewall))
$(eval $(call BuildPackage,netbird))
$(eval $(call BuildPackage,netbird-server))
