// Copyright 2026. SPDX-License-Identifier: BSD-3-Clause
//go:build !linux || !arm64 || boringcrypto

package cipher

func NewNSSGCM(key []byte, fallback AEAD) AEAD { return fallback }
func NSSStats() [5]uint64                      { return [5]uint64{} }

func NSSRecordsEnabled() bool { return false }
