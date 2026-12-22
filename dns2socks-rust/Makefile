# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2017-2024 Zxlhhyccc <zxlhhyccc@gmail.com>
# Copyright (C) 2021-2024 ImmortalWrt.org

include $(TOPDIR)/rules.mk

PKG_NAME:=dns2socks-rust
PKG_VERSION:=0.2.6
PKG_RELEASE:=1

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=https://codeload.github.com/tun2proxy/dns2socks/tar.gz/v$(PKG_VERSION)?
PKG_HASH:=c90e9cf8da4d2b01618110ea8416ff6c53e17efd8319ee5ec12132fd14b35ec0
PKG_BUILD_DIR:=$(BUILD_DIR)/dns2socks-$(PKG_VERSION)

PKG_MAINTAINER:=Zxlhhyccc <zxlhhyccc@gmail.com>
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE

PKG_BUILD_PARALLEL:=1

#RUST_PKG:=dns2socks

ifneq ($(wildcard $(INCLUDE_DIR)/rust-package.mk),)
  RUST_MK_DIR:=$(INCLUDE_DIR)
else
  RUST_MK_DIR:=$(TOPDIR)/feeds/packages/lang/rust
  PKG_BUILD_DEPENDS+=rust/host
endif

include $(INCLUDE_DIR)/package.mk
include $(RUST_MK_DIR)/rust-package.mk

define Package/dns2socks-rust
    SECTION:=net
    CATEGORY:=Network
    SUBMENU:=IP Addresses and Names
    TITLE:=DNS forwards to SOCKS5 server
    URL:=https://github.com/tun2proxy/dns2socks.git
    DEPENDS:=$$(RUST_ARCH_DEPENDS)
endef

define Package/dns2socks-rust/description
  This is a DNS server that forwards DNS requests to a SOCKS5 server.
endef

define Build/Compile
	$(call Build/Compile/Cargo,,--all-features)
endef

define Package/dns2socks-rust/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUSTC_TARGET_ARCH)/release/dns2socks $(1)/usr/bin/dns2socks-rust
endef

$(eval $(call BuildPackage,dns2socks-rust))
