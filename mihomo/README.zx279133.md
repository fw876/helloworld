# ZX279133 AES-GCM for Xray and Mihomo

Each package carries its own patch adding `tools/zx279133/` to the unpacked
source. Copying a package directory also copies its complete SEC support.
The Makefile selects this private Go overlay for `zte/zx279133` on arm64.
Other arm64 targets retain the AN7581 EIP93 overlay.

SSR Plus and Nikki use the installed cores directly. Replacing a core with
a third-party binary may remove the integration.

## Go AES-GCM runtime selection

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

## TLS 1.3 TCP relays

On ZX279133, Xray and Mihomo automatically try Linux kTLS for plain TCP
Trojan and VLESS outbounds with negotiated AES-128-GCM or AES-256-GCM.
Both REDIR and TPROXY TCP inbounds can use the same outbound path. No
LuCI switch is needed. Build with the package Makefile so the local
module file and Go overlay are both used. Staged copies of the core's
pinned dependencies keep the source in the shared Go module cache intact.

The TLS library performs the configured handshake and peer checks before
enabling either direction. Standard TLS clients prefer AES on this SoC.
Explicit uTLS ClientHello profiles retain their cipher order. The relay
does not splice UDP, Vision, REALITY, mux or framed transports. TLS 1.2,
ChaCha20, unsupported sockets and unavailable kernel offload continue
through the normal Go record path. A key-update or authenticated record
failure after activation terminates that direction.

* Uploads use a nonblocking pipe and splice to queue up to 256 KiB per
  transfer. The kernel frames and encrypts the records using the SEC
  driver and its DMA pool.
* Downloads use recvmsg with record-type metadata. Go forwards each batch
  from the same buffer. The TLS library processes tickets, alerts and
  key updates. A busy download can grow from one record to 1 MiB after
  64 KiB of traffic. Each TLS implementation admits at most 12 such
  buffers. Other streams continue with a single record.
* Linux batches records through the socket. There is no separate userspace
  batch ioctl for kTLS. The SEC driver may use bounce buffers. A successful
  splice does not prove that the DMA operation ran in place.

Set `ZX279133_KTLS=off` for a process to keep the earlier SEC overlay and
disable kTLS. `ZX279133_GCM=off` disables both. For a short diagnostic run
`ZX279133_KTLS_DEBUG=1` reports negotiated versions, cipher IDs and active
directions without logging traffic secrets.

Watch `/proc/net/tls_stat` for the Linux TLS software stack's TX and RX
sockets. Check `gcm(aes)`, `gcm_dma_paths` and `pd0_bpool` in
`/sys/kernel/debug/zx279133-ipsec/stats` separately to confirm SEC work
and buffer use. The device also handles unrelated traffic, so record
deltas while running an isolated transfer and verify payloads at both ends.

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

For the kTLS loopback check, generate the full overlay and compile a test
binary from the same patched source. Select the TLS package for the core.

```sh
python3 -B tools/zx279133/ktls.py --go go --out "$out"
tls=crypto/tls
if grep -q '^module github.com/metacubex/mihomo' go.mod; then
    tls=github.com/metacubex/tls
fi
go test -c -overlay="$out/overlay.json" -modfile="$out/zx.mod" -o "$out/ktls.test" "$tls"
```

On the target, run `./ktls.test -test.v -test.run '^TestZXKTLS$'` and
repeat with `ZX279133_KTLS=off`. Check the socket and SEC deltas to
distinguish an offloaded run from the supported software fallback.
