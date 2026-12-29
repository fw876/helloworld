# SPDX-License-Identifier: BSD-3-Clause
# Keep the patched TLS implementations private to this application build.
EIP196_OVERLAY:=$(PKG_BUILD_DIR)/.eip196-overlay
define Build/Compile
	$(GO_PKG_VARS) python3 -B $(EIP196_DIR)/overlay.py \
		--app $(PKG_NAME) --project $(PKG_BUILD_DIR) --out $(EIP196_OVERLAY)
	$(call GoPackage/Build/Compile,-overlay=$(EIP196_OVERLAY)/overlay.json -modfile=$(EIP196_OVERLAY)/eip196.mod)
endef
