include $(TOPDIR)/rules.mk

PKG_NAME:=xray-core
PKG_VERSION:=26.11.9
PKG_RELEASE:=11

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=https://codeload.github.com/XTLS/Xray-core/tar.gz/v$(PKG_VERSION)?
PKG_HASH:=d5a47bed1b85e1cdfe3cb2f88a02e2db7144f0f8bee541d20b84fafa8fdf6c8d

PKG_MAINTAINER:=Tianling Shen <cnsztl@immortalwrt.org>
PKG_LICENSE:=MPL-2.0 GPL-3.0-or-later MIT
PKG_LICENSE_FILES:=LICENSE proxy/anytls/LICENSE.sing-anytls proxy/naive/LICENSE.sing-box proxy/shadowsocksr/LICENSE proxy/tuic/LICENSE.mihomo proxy/snell/LICENSE.mihomo transport/internet/shadowtls/LICENSE.mihomo transport/internet/kcptun/LICENSE.mihomo transport/internet/kcptun/LICENSE.kcptun

PKG_BUILD_DIR:=$(BUILD_DIR)/Xray-core-$(PKG_VERSION)
# Discover the sibling UPX provider during feed indexing and installed
# host providers during package scans. Track the package list stamp too
# so removing UPX also invalidates cached build dependencies.
SCAN_DEPS = $(TARGET_STAMP) $(TOPDIR)/$(SCAN_DIR)/upx/Makefile $(TOPDIR)/package/upx/Makefile $(TOPDIR)/package/*/upx/Makefile $(TOPDIR)/package/*/*/upx/Makefile
UPX_HOST_MK:=$(shell grep -sl '^[[:space:]]*[$$].*call HostBuild' $(filter %/Makefile,$(SCAN_DEPS)))
PKG_BUILD_DEPENDS:=golang/host $(if $(UPX_HOST_MK),!loongarch64:upx/host)
PKG_CONFIG_DEPENDS:=CONFIG_XRAY_CORE_NAIVE CONFIG_TARGET_BOARD CONFIG_TARGET_SUBTARGET
PKG_BUILD_PARALLEL:=1
PKG_USE_MIPS16:=0
PKG_BUILD_FLAGS:=no-mips16

GO_PKG:=github.com/xtls/xray-core
GO_PKG_LDFLAGS:=-s -w
GO_PKG_BUILD_PKG:=$(GO_PKG)/main
GO_PKG_LDFLAGS_X:= \
	$(GO_PKG)/core.build=OpenWrt \
	$(GO_PKG)/core.version=$(PKG_VERSION)

ifeq ($(BOARD)/$(SUBTARGET),ipq53xx/generic)
  EIP196_DIR:=$(abspath $(realpath $(CURDIR))/../include/eip196)
  PKG_FILE_DEPENDS+=$(EIP196_DIR)
endif

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

# Xray is a standalone executable. Staging its Go sources can copy stale
# dependency symlinks back into the same import path on incremental builds.
Build/InstallDev:=

# Cronet's native archives contain LLVM bitcode. Use its matching linker while
# retaining OpenWrt's target GCC, sysroot, ABI flags and C runtime.
CRONET_CLANG_VERSION:=llvmorg-24-init-3796-g20e97c4b-27
CRONET_CLANG_FILE:=clang-$(CRONET_CLANG_VERSION).tar.xz
CRONET_CLANG_DIR:=$(PKG_BUILD_DIR)/.cronet-clang

ifeq ($(CONFIG_XRAY_CORE_NAIVE),y)
  GO_PKG_TAGS+=with_naive_outbound
  # Cronet selects its static archive by filename, which cgo rejects by default.
  GO_PKG_VARS+=CGO_LDFLAGS_ALLOW='-l:libcronet[.]a'
  ifeq ($(CONFIG_USE_MUSL),y)
    GO_PKG_TAGS+=with_musl
  endif
  # golang-package.mk also appends TARGET_LDFLAGS through -extldflags, after
  # CGO_LDFLAGS. Select LLD here so the SDK cannot override it with ld.bfd.
  TARGET_LDFLAGS:=$(filter-out -fuse-ld=%,$(TARGET_LDFLAGS)) -B$(CRONET_CLANG_DIR)/bin -fuse-ld=lld $(if $(filter arm i386 mipsel loongarch64,$(ARCH)),-Wl$(comma)-no-pie) $(if $(filter loongarch64,$(ARCH)),-Wl$(comma)--no-relax)

  ifeq ($(HOST_OS)-$(HOST_ARCH),Linux-x86_64)
    define Download/cronet-clang
      URL:=https://commondatastorage.googleapis.com/chromium-browser-clang/Linux_x64
      URL_FILE:=$(CRONET_CLANG_FILE)
      FILE:=$(CRONET_CLANG_FILE)
      HASH:=968195fa0b49958e066695df2c7c985d169a20fa06eedb8fcef900a6030edcb0
    endef
    $(eval $(call Download,cronet-clang))
  endif

  define Build/Prepare
	@if [ "$(HOST_OS)-$(HOST_ARCH)" != "Linux-x86_64" ]; then \
		echo "xray-core: Naive outbound requires a Linux x86_64 build host; disable CONFIG_XRAY_CORE_NAIVE on this host." >&2; \
		exit 1; \
	fi
	$(call Build/Prepare/Default)
	$(INSTALL_DIR) $(CRONET_CLANG_DIR)
	$(TAR) -xJf $(DL_DIR)/$(CRONET_CLANG_FILE) -C $(CRONET_CLANG_DIR)
  endef
endif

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
# Reuse the packed copy across reconfiguration when Go produces identical bytes.
XRAY_UPX:=$(if $(and $(UPX_HOST_MK),$(filter-out loong64,$(GO_ARCH))),$(STAGING_DIR_HOST)/bin/upx)
define Build/Install
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/.upx
	set -e; cd $(PKG_BUILD_DIR)/.upx; \
		src="$(GO_PKG_BUILD_BIN_DIR)/main"; \
		if [ -f xray ] && [ -f sha256sums ] && \
			sha256sum "$$$$src" $(XRAY_UPX) xray | cmp -s - sha256sums; then \
			echo "xray-core: reusing cached binary"; \
		else \
			$(INSTALL_BIN) "$$$$src" xray.tmp; \
			$(if $(XRAY_UPX),$(XRAY_UPX) --lzma --best xray.tmp;) \
			mv -f xray.tmp xray; \
			sha256sum "$$$$src" $(XRAY_UPX) xray > sha256sums; \
		fi
endef

# Go's -s -w flags strip the binary before UPX; do not strip it again.
RSTRIP:=:

define Package/xray-core
  TITLE:=A platform for building proxies to bypass network restrictions
  SECTION:=net
  CATEGORY:=Network
  URL:=https://xtls.github.io
  DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle
endef

define Package/xray-core/config
  config XRAY_CORE_NAIVE
    bool "Enable NaiveProxy outbound (Chromium/Cronet)"
    depends on PACKAGE_xray-core
    depends on (aarch64 || arm || i386 || x86_64 || mipsel || riscv64 || loongarch64)
    depends on (USE_MUSL || USE_GLIBC)
    depends on !arm || (arm_v7 && HAS_FPU)
    default $(if $(filter Linux-x86_64,$(HOST_OS)-$(HOST_ARCH)),y,n)
    help
      Link Chromium/Cronet for NaiveProxy HTTP/2 and HTTP/3 outbounds.
      Requires an x86_64 Linux build host and adds a native library to Xray.
      Disabled by default on other build hosts, including ARM and ARM64.
      Naive inbound support remains available when this option is disabled.
endef

define Package/xray-core/description
  Xray, Penetrates Everything. It helps you to build your own computer network.
  It secures your network connections and thus protects your privacy.
endef

define Package/xray-core/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/.upx/xray $(1)/usr/bin/xray
endef

$(eval $(call BuildPackage,xray-core))
