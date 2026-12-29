include $(TOPDIR)/rules.mk

PKG_NAME:=mihomo
PKG_VERSION:=1.19.35
PKG_RELEASE:=7

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/MetaCubeX/mihomo.git
PKG_SOURCE_VERSION:=v$(PKG_VERSION)
PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_SUBDIR:=$(PKG_NAME)-$(PKG_VERSION)
PKG_MIRROR_HASH:=bf9a766e66e21297be413bae8a5118e93ecc15dd3ee97b5939c5b33a7fbbbae7

PKG_LICENSE:=GPL3.0+
PKG_MAINTAINER:=Joseph Mory <morytyann@gmail.com>

# Discover the sibling UPX provider during feed indexing and installed
# host providers during package scans. Track the package list stamp too
# so removing UPX also invalidates cached build dependencies.
SCAN_DEPS = $(TARGET_STAMP) $(TOPDIR)/$(SCAN_DIR)/upx/Makefile $(TOPDIR)/package/upx/Makefile $(TOPDIR)/package/*/upx/Makefile $(TOPDIR)/package/*/*/upx/Makefile
UPX_HOST_MK:=$(shell grep -sl '^[[:space:]]*[$$].*call HostBuild' $(filter %/Makefile,$(SCAN_DEPS)))
PKG_BUILD_DEPENDS:=golang/host $(if $(UPX_HOST_MK),!loongarch64:upx/host)
PKG_CONFIG_DEPENDS:=CONFIG_TARGET_BOARD CONFIG_TARGET_SUBTARGET
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

PKG_BUILD_VERSION:=v$(PKG_VERSION)
PKG_BUILD_TIME:=$(shell date -u -Iseconds)

GO_PKG:=github.com/metacubex/mihomo
GO_PKG_LDFLAGS:=-s -w
GO_PKG_LDFLAGS_X:=$(GO_PKG)/constant.Version=$(PKG_BUILD_VERSION) $(GO_PKG)/constant.BuildTime=$(PKG_BUILD_TIME)
GO_PKG_TAGS:=with_gvisor
GO_PKG_INSTALL_BIN_PATH:=/usr/libexec

ifeq ($(BOARD)/$(SUBTARGET),ipq53xx/generic)
  EIP196_DIR:=$(abspath $(realpath $(CURDIR))/../include/eip196)
  PKG_FILE_DEPENDS+=$(EIP196_DIR)
endif

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

# Select a package-local overlay without exposing platform-specific Kconfig
# symbols to feed consumers. The EIP93 overlay checks for AN7581 at runtime.
ifneq ($(EIP196_DIR),)
  include $(EIP196_DIR)/package.mk
else ifeq ($(GO_ARCH),arm64)
  GO_GCM_OVERLAY:=$(if $(filter zte/zx279133,$(BOARD)/$(SUBTARGET)),zx279133,eip93)
  GO_GCM_DIR:=$(PKG_BUILD_DIR)/.$(GO_GCM_OVERLAY)-overlay
  GO_GCM_TOOL:=$(if $(filter zx279133,$(GO_GCM_OVERLAY)),ktls,overlay)
  GO_GCM_ARGS:=-overlay=$(GO_GCM_DIR)/overlay.json $(if $(filter zx279133,$(GO_GCM_OVERLAY)),-modfile=$(GO_GCM_DIR)/zx.mod)
  ifeq ($(BOARD)/$(SUBTARGET),airoha/an7581)
    GO_GCM_TOOL:=ktls
    GO_GCM_ARGS+=-modfile=$(GO_GCM_DIR)/eip93.mod
  endif
  define Build/Compile
	$(GO_PKG_VARS) python3 -B $(PKG_BUILD_DIR)/tools/$(GO_GCM_OVERLAY)/$(GO_GCM_TOOL).py --go go --out $(GO_GCM_DIR)
	$(call GoPackage/Build/Compile,$(GO_GCM_ARGS))
  endef
endif

# UPX cannot pack LoongArch ELF files.
# Keep Go's output intact and let the .built stamp guard the packed copy.
define Build/Install
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/.upx
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/mihomo $(PKG_BUILD_DIR)/.upx/mihomo
	$(if $(and $(UPX_HOST_MK),$(filter-out loong64,$(GO_ARCH))),$(STAGING_DIR_HOST)/bin/upx --lzma --best $(PKG_BUILD_DIR)/.upx/mihomo)
endef

# Go's -s -w flags strip the binary before UPX; do not strip it again.
RSTRIP:=:

define Package/mihomo
  SECTION:=net
  CATEGORY:=Network
  TITLE:=A rule based proxy in Go.
  URL:=https://wiki.metacubex.one
  DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle
  ALTERNATIVES:=\
    300:/usr/bin/mihomo:/usr/libexec/mihomo
endef

define Package/mihomo/description
  Mihomo is a rule based proxy in Go.
endef

define Package/mihomo/install
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/.upx/mihomo $(1)/usr/libexec/mihomo
endef

define Build/Prepare
	$(Build/Prepare/Default)
	$(RM) -r $(PKG_BUILD_DIR)/rules/logic_test
endef

$(eval $(call GoBinPackage,mihomo))
$(eval $(call BuildPackage,mihomo))
