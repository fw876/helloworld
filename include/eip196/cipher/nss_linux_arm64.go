// SPDX-License-Identifier: BSD-3-Clause
//go:build linux && arm64 && !boringcrypto

package cipher

import (
	"bytes"
	"crypto/internal/fips140"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
)

const nssMaxRequest = 65023

var nssVerify = os.Getenv("EIP196_TLS_VERIFY") == "1"
var nssMode = func() string {
	if fips140.Enabled {
		return ""
	}
	mode := os.Getenv("EIP196_TLS")
	if mode == "cpu-batch" {
		return mode
	}
	if (mode == "" || mode == "dmabuf") && nssCompatible() {
		if _, err := os.Stat("/dev/nss-crypto-dmabuf"); err == nil {
			return "dmabuf"
		}
	}
	return ""
}()

// NSSRecordsEnabled reports availability for record-aware TCP adapters.
// The negotiated cipher and actual per-direction allocation are checked separately.
func NSSRecordsEnabled() bool { return nssMode != "" }

var nssWarn sync.Once
var nssCreated, nssClosed, nssSeals, nssOpens, nssFallbacks atomic.Uint64

// NSSStats exposes aggregate session and record counts for interop tests.
func NSSStats() [5]uint64 {
	return [5]uint64{nssCreated.Load(), nssClosed.Load(), nssSeals.Load(), nssOpens.Load(), nssFallbacks.Load()}
}

func nssWarning(err error) {
	nssWarn.Do(func() { fmt.Fprintln(os.Stderr, "EIP196 TLS using CPU fallback", err) })
}

var nssCompatible = sync.OnceValue(func() bool {
	dt, err := os.ReadFile("/proc/device-tree/compatible")
	if err != nil {
		return false
	}
	for _, name := range bytes.Split(dt, []byte{0}) {
		if string(name) == "qcom,ipq5332" {
			return true
		}
	}
	return false
})

// NewNSSGCM is used only by the TLS 1.2 and 1.3 record ciphers. Retain
// the negotiated software AEAD when the board or device is unavailable.
func NewNSSGCM(key []byte, fallback AEAD) AEAD {
	if fips140.Enabled ||
		(len(key) != 16 && len(key) != 32) || fallback.NonceSize() != 12 || fallback.Overhead() != 16 {
		return fallback
	}
	if NSSRecordsEnabled() {
		return newNSSDMA(key, fallback)
	}
	return fallback
}
