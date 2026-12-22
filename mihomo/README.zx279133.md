# ZX279133 AES-GCM for Xray and Mihomo

Each package carries its own patch adding `tools/zx279133/` to the unpacked
source. Copying a package directory also copies its complete SEC support.
The Makefile selects this private Go overlay for `zte/zx279133` on arm64.
Other arm64 targets retain the AN7581 EIP93 overlay.

SSR Plus and Nikki use the installed cores directly. Replacing a core with
a third-party binary may remove the integration.

## Runtime selection

The overlay only runs on Linux arm64 with a matching ZTE device tree, the
generic Go AES implementation, FIPS mode disabled and a usable version 1
/dev/zx279133-sec interface. The driver must support the selected AES key
size. The stock Go implementation handles other machines, unsupported
record sizes, nonstandard nonces or tags, unavailable sessions and device
I/O failures. Authentication failures return an error without publishing
the destination. Set ZX279133_GCM=off in the process environment to use
the stock Go path for comparison.

Eligible records use a 12-byte nonce, a 16-byte tag, at most 128 bytes
of additional authenticated data and at least 512 bytes of payload. The
payload, tag and additional data together must fit the 65280-byte SEC
limit. A process can use at most half the device session table, leaving
space for other applications.

One device file owns four independent 64 KiB DMA slots per process. A
GCM instance requests a hardware session lazily on its first eligible
record and releases it through a Go runtime cleanup. The kernel releases
remaining sessions when the file closes. Data is copied into a slot to
preserve the input for in-place calls, then copied out on success. The
slot's used bytes are cleared before reuse.

## Verification

Build the package with the target Go toolchain. For device tests, export
the same GOROOT, PATH and Go environment used by the package build, then
run the following from the patched source directory under `build_dir`.

```sh
export GOOS=linux GOARCH=arm64 CGO_ENABLED=0
out=$(mktemp -d)
python3 tools/zx279133/overlay.py --go go --out "$out"
go test -c -overlay="$out/overlay.json" -o "$out/gcm.test" crypto/internal/fips140/aes/gcm
```

Copy gcm.test to the board. Run it with access to /dev/zx279133-sec.

```sh
./gcm.test -test.v -test.run '^TestZX'
ZX279133_GCM=off ./gcm.test -test.v -test.run '^TestZX'
```

For application checks, sample pd1_hw_fifo and pd1_dev_sec in
/sys/kernel/debug/zx279133-ipsec/stats before and after a sustained
AES-GCM transfer. Check both directions against a stock peer. The FIFO
counters are device-wide. Isolate other SEC users while comparing the
same workload with hardware enabled and disabled. The negative tests
deliberately submit invalid records and increment the hardware error
counter. Keep those tests separate from throughput measurements.

The overlay depends on Go's internal AES-GCM layout. Review new toolchain
versions and repeat the hardware tests when changing the overlay or UAPI.
