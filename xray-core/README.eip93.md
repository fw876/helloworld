# AN7581 EIP93 hybrid AES-GCM

Xray 26.11.9-r10 includes an automatic AN7581-only AES-GCM path through Linux AF_ALG.
EIP93 performs AES-CTR. The CPU runs GHASH.

The ARM64 package build generates a private Go source overlay. It never changes
the shared toolchain. The overlay is checked against Go 1.27's implementation;
unknown source layouts fail the build so that they can be reviewed explicitly.
Go TLS/uTLS and other users of Go AES-GCM can use it. Native Cronet TLS does not.
AF_ALG keeps the original TLS framing, nonce management and overlap checks.
The input uses two sendmsg iovecs for AAD and payload. Output stays private
until the kernel succeeds, including in-place decryption.

## Automatic kTLS TX on the AN7581 BSP

Xray checks the board and crypto providers, then reads
`/sys/module/tls/parameters/tx_rekey` once. With a value of `Y`, the
default is kernel TLS transmission for eligible connections. On an older
BSP without this capability, Go or uTLS keeps the original writer.
The AN7581 kernel needs CONFIG_TLS, the EIP93 and NEON provider preference
and the TLS 1.3 TX rekey backport.

Only direct VLESS TCP without a flow or extra VLESS encryption and direct
Trojan TCP are eligible. The TLS implementation must own a raw TCP socket
and negotiate TLS 1.3 AES-128-GCM or AES-256-GCM. The handshake and receive
path stay in Go or uTLS. Peer verification and cipher negotiation are
unchanged. Vision, REALITY, mux, framed transports, QUIC, TLS 1.2 and
ChaCha20 keep their usual paths.

* Set `XRAY_EIP93_KTLS_DEBUG=1` to confirm successful TX handoff.
* Set `XRAY_EIP93_KTLS=off` to keep AF_ALG and disable kernel TLS TX.
  An unset variable or `auto` restores automatic selection.
* `XRAY_EIP93_KTLS=tx` explicitly requests TX even on an older BSP.
  Such kernels may reject traffic key changes.
* `XRAY_EIP93=off` disables both backends.

If initial setup fails, the existing userspace writer stays active.
After handoff, alerts and handshake records use TLS_SET_RECORD_TYPE.
A requested KeyUpdate is answered under the current key. Then Xray
sets the next TX key, IV and sequence before writing more data. A failed
replacement closes the connection to prevent sending with a stale key.

## TLS 1.3 KeyUpdate regression on the HG5382A

The 5.4.302 BSP with automatic TX was tested using the installed package
after a firmware upgrade and reboot. With EIP93 and NEON GHASH present,
`/sys/module/tls/parameters/tx_rekey` reported `Y`. An independent OpenSSL
peer verified AES-128-GCM and AES-256-GCM over VLESS and Trojan TCP in
both endpoint roles. Each request required a KeyUpdate reply and a
byte-for-byte round trip of application data through the same connection.
Eight concurrent VLESS streams also passed 64 updates per connection.

For a regression, omit `XRAY_EIP93_KTLS`, enable
`XRAY_EIP93_KTLS_DEBUG=1` and check for `kTLS TX active`. The values
4865 and 4866 denote TLS 1.3 AES-128-GCM and AES-256-GCM. Request updates
using `SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED)` on the peer, drive
the handshake, then send and read back data. Repeat with
`XRAY_EIP93_KTLS=off` and check that the TX activation log is absent.
On a BSP without the rekey parameter, the automatic mode should also
leave the userspace writer active.

## Automatic selection and fallback

- Read the NUL-delimited root DT `compatible` property from sysfs or procfs.
- Enable only `airoha,an7581` / `airoha,en7581`, with no ARM AES instructions.
- Explicitly exclude AN7583/EN7583, other platforms, missing/malformed DT and FIPS.
- Use only standard 12-byte nonces, 16-byte tags and 4–32 KiB payloads.
- Bind the exact AF_ALG composition `gcm_base(ctr(aes-eip93),ghash-neon)`
  first. On any bind error, try `ghash-generic` and then `ghash-lib`
  (Linux 7.3) with the same hardware CTR driver. If all fail, keep Go GCM.
- For AN7581 Go TLS and uTLS AES-GCM streams, coalesce already queued
  multi-buffer writes of at least 4 KiB into chunks up to 16 KiB. Split a
  short final tail across the last two writes to keep both at least 4 KiB.
  Flush every call. Go controls the actual record sizes. Single-buffer
  writes, non-GCM suites and the global Xray buffer size are unchanged.
  Set `XRAY_EIP93_BULK=off` to disable only coalescing.
- Verify each newly opened key against Go encryption/decryption and bad-tag
  rejection before using it. Bound sockets, serialize each key's operations,
  set socket timeouts and clear private buffers. The kernel must also be healthy;
  socket timeouts do not recover a hung DMA engine.
- Missing modules, failed verification or syscall errors use the original Go
  implementation. Authentication failures remain failures.
- `XRAY_EIP93=off` disables the optimization; there is no force-enable override.

The first successful activation logs the driver name, for example
`Xray EIP93: AN7581 AES-GCM hybrid backend enabled (AF_ALG) gcm_base(ctr(aes-eip93),ghash-neon)`.
This message alone is not performance evidence; use engine interrupt counters.

Firmware needs `kmod-crypto-hw-airoha-eip93`, `kmod-crypto-gcm`, `kmod-crypto-user` and
GHASH/DES dependencies. The QWRT EIP93 package selects these dependencies.
BSP 5.4 needs the supplied driver and DT node. Linux 6.18 uses its native driver
with matching DMA cache-line and immutable-SA fixes. Linux 7.3 carries the
same protections plus the CTR next-IV carry fix, and additionally
needs the supplied AF_ALG exception for the exact EIP93 hybrid GCM driver;
leave `crypto.af_alg_restrict` at its default value. Native hardware authenc
is withheld because its bad-tag tests fail; hybrid GCM authenticates through
the kernel GCM implementation and passes its own bad-tag tests. AN7583 remains on the normal
Xray path until separate hardware measurements justify an alternative.

## Historical validation (26.10.31)

The entire 100–190 patch stack replays on the official 26.10.31 archive with
`patch --fuzz=0`. The version upgrade refreshed dependency contexts and fixed
patch 100's TLS protobuf descriptor length; `infra/conf` tests catch that issue.
Existing protocol packages compile and their available tests pass. The ARM64
OpenWrt package also builds with `with_naive_outbound with_musl` and Cronet LLD.
This is not a claim of rerunning every historical cross-core protocol matrix.

On Nokia XG-040G-MD UBI / AN7581 / Linux 5.4.302:

- AES-128/192/256 comparisons against the independent Go generic implementation.
- Payload boundaries, in-place operations, corrupted tags, concurrent requests,
  closed-socket fallback, nonstandard nonce/tag exclusion and the off switch.
- Go `crypto/cipher` short regression suite on the device.
- Ordinary client → optimized server and optimized client → ordinary server,
  plus ordinary controls, using VLESS/TLS 1.2 AES-256-GCM. Each connection sends
  and receives deterministic data and checks SHA-256. Hardware interrupts grow
  only in optimized runs.

Local raw evidence and reproducible test sources:
`/home/lean/Desktop/airoha-5.4-evidence/eip93-20261022/`.

## Historical Xray throughput (Nokia XG-040G-MD)

VLESS/TLS 1.2, server restricted to AES-256-GCM, same patched source and
Naive/Cronet build features. AN7581 at 1.2 GHz, Gigabit LAN. Each of two
alternating runs per row sends and receives 32 MiB and verifies SHA-256.
The optimized binary is the packaged UPX artifact; startup completes before
timing. Both ordinary-client/optimized-server and optimized-client/ordinary-
server directions passed. Values are mean Mbps; connection/relay overhead is
included. Receive results varied roughly 95–112 Mbps across optimized runs.
These final measurements use the driver extracted from the final IPK, including
the immutable-SA and native-authenc fixes; see `xray-e2e-packaged-final.log`.

| AN7581 role | Build | Router sends | Router receives |
| --- | --- | ---: | ---: |
| server | normal | 35.0 | 32.1 |
| server | eip93 | 136.6 | 98.2 |
| client | normal | 34.4 | 32.5 |
| client | eip93 | 133.3 | 104.5 |

All eight runs agree on SHA-256:
`e09320c5b00b34bb704802136c599a95b3996332ba84d7c7f21112b6231b6bd0`.
Ordinary runs add no EIP93 interrupts; each optimized run adds 8198.

This supports enabling the AN7581 path for bulk Go AES-GCM traffic, with
roughly 3–4x throughput versus ordinary Go. It does not imply gigabit GCM,
the same gain over optimized OpenSSL, or any measured benefit on AN7583.

The packaged binary with `XRAY_EIP93=off` also passed bidirectional hash
checks at 33.5/34.9 Mbps, with no EIP93 interrupt increase. The host AMD64
Go cipher regression passes with the overlay present and acceleration disabled.

The native-authenc quarantine preserves the kernel `authenc` composition over
EIP93 CBC/HMAC primitives. That composed implementation passes 12- and 13-byte
AAD encryption/decryption and corrupted-tag tests; `/proc/crypto` identifies
its module as `authenc`, rather than `crypto_hw_eip93`.

The final Nokia UBI firmware builds and includes Xray 26.10.21, EIP93, libdes,
GCM, GHASH and AF_ALG modules. Its embedded FIT DTB has the EIP93 node at
0x1fb70000 / GIC SPI 44. All 16 generated AN7581 BSP DTBs contain that node,
including standalone Nokia, Fiberhome and W1700K DTS layouts.

The final image passes `sysupgrade -T` on the Nokia test board
(`Signature check OK`). This validates the image without flashing it.
The board governor is restored to `schedutil` and test proxy processes stop
after each run. The final driver remains loaded temporarily for inspection.

## Linux 7.3 regression validation (2026-10-29)

On H3C HM2004-DU, five repeated hardware test runs passed AES-128/192/256-GCM,
boundary lengths, in-place operations, concurrent use, bad-tag rejection and
closed-socket fallback. CBC encrypt/decrypt/encrypt and CTR exact-rollover IV
tests failed with the original 7.3 driver and passed after the driver fixes.
The packaged Xray completed a 4 MiB AES-256-GCM Shadowsocks transfer with
matching SHA-256 and EIP93 activation at both ends. The disabled backend
completed the same transfer without increasing EIP93 interrupts.
`crypto.af_alg_restrict` remained at 1. These are correctness checks, not
throughput measurements. The legacy 5.4 name is retained; 5.4 hardware was
not rerun in this validation.

## Xray 26.10.29 regression validation (2026-10-31)

All ten patches were refreshed using temporary files and labeled unified diffs.
They replay on the official v26.10.29 archive with zero fuzz and no offsets.
The ARM64 OpenWrt package builds with Naive/Cronet enabled and passes the UPX
integrity check. Configuration, AnyTLS and VMess tests pass; the other added
protocol packages compile in the focused regression run.

On FiberHome HG5585F CT / AN7581 / Linux 7.3, the package was installed as
26.10.29-1 and its binary hash matched the IPK. The EIP93 hardware tests pass
AES-128/192/256, payload boundaries, in-place operations, bad-tag rejection,
concurrency and closed-socket fallback. A 4 MiB AES-256-GCM Shadowsocks
loopback transfer with both peers in the packaged Xray matches SHA-256
`2b07811057df887086f06a67edc6ebf911de8b6741156e7a2eb1416a4b8b1b2e`.
With `XRAY_EIP93=off`, the interrupt count stays at 1818; the enabled run
increases it to 2651, and unmodified `/sbin/usage` reports the same count.
`crypto.af_alg_restrict` remains 1.

These checks use the fixed EIP93 and AF_ALG modules loaded temporarily on the
test machine. They establish correctness and acceleration activation, not
throughput, a full firmware build or persistence of the kernel fixes after
reboot. The firmware must include the matching Linux 7.3 fixes.

## Xray 26.10.31 build validation (2026-11-01)

The source archive SHA-256 is
`be44f95d497ad4ba6e9d1dcfbbd71e8e51f812aff077d4c15c9947eff5e3046a`.
All ten patches replay with zero fuzz and zero offsets. Temporary files and
labeled unified diffs refresh the changed dependency contexts in patches 150
and 180, including upstream's protoc-gen-go-grpc update to 1.6.2.

EIP93 backend selection now tries the exact `ghash-lib` composition after any
legacy-name bind error, matching the Mihomo compatibility behavior. An ARM64
QEMU regression checks success, missing algorithms, invalid arguments, absent
drivers and permission errors, including failure of both names. DT gating and
the Go GCM tests pass; the hardware-only test is skipped without AN7581.

The ARM64 OpenWrt package builds with Naive/Cronet, musl and the private EIP93
Go overlay enabled. Configuration, AnyTLS and VMess tests pass, and the other
added protocol packages compile. The resulting ARM64 program starts under QEMU
and reports 26.10.31; the UPX integrity check passes.

This run does not repeat the historical board tests or validate Linux 7.3
hardware throughput. The matching kernel EIP93/AF_ALG fixes described above
remain required; native Cronet TLS does not use the Go acceleration overlay.
Local build and regression logs: `/tmp/xray-26.10.31-validation/`.
