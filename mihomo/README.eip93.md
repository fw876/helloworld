# AN7581 EIP93 hybrid AES-GCM

Mihomo 1.19.35-r6 uses a package-local Go overlay for AES-GCM. The EIP93
engine performs AES-CTR and the CPU runs GHASH. No shared modules or Go
toolchain files are modified.

## Automatic selection

The ARM64 build checks for AN7581 or EN7581 in the NUL-terminated root
DT compatible property. It excludes AN7583 and EN7583, other platforms,
malformed or missing DT data, FIPS mode and CPUs with ARM AES instructions.

Eligible Go AES-GCM operations use Linux AF_ALG with 12-byte nonces,
16-byte tags, 4–32 KiB of payload and up to 256 bytes of associated data.
Binding first tries `gcm_base(ctr(aes-eip93),ghash-neon)`. If that fails,
it tries `ghash-generic` and then `ghash-lib` with the same CTR driver.
The first verified operation prints the selected driver, for example

```
Mihomo EIP93: AN7581 AES-GCM hybrid backend enabled (AF_ALG) gcm_base(ctr(aes-eip93),ghash-neon)
```

Mihomo verifies each new key against Go encryption, decryption and an
invalid tag. It limits operation sockets to 128, serializes calls per key
and sets socket timeouts. AAD and payload use separate sendmsg iovecs.
Output stays private until authentication succeeds, even with in-place
decryption. Unsupported requests and operational failures fall back to
Go. Authentication failures remain failures.

QWRT needs a working EIP93 device, GCM, GHASH and AF_ALG. Check the driver
log and interrupt deltas for `1fb70000.crypto` during a transfer. Socket
timeouts cannot recover a hung kernel DMA engine.

## TLS on the AN7581 BSP

The airoha/an7581 build uses private copies of the pinned MetaCubeX TLS
and uTLS modules. The following optimizations apply to direct VLESS TCP
without flow or additional encryption and direct Trojan TCP without an
extra cipher. Framed transports, Vision, REALITY and QUIC stay on their
existing paths. Cipher negotiation and peer verification are unchanged.

* For TLS 1.2 and 1.3 AES-GCM, split large writes already supplied by
  Mihomo into records of up to 16 KiB. Spread a short tail across two
  records to keep both at least 4 KiB. There is no extra copy or wait
  for another read. Set `MIHOMO_EIP93_BULK=off` to keep the original sizing.
* Kernel TLS TX is automatic on a rekey-capable BSP. It requires a raw
  TCP socket, TLS 1.3 AES-128-GCM or AES-256-GCM, the EIP93 and NEON
  providers, CONFIG_TLS and `Y` in `/sys/module/tls/parameters/tx_rekey`.
  The AN7581 BSP selects the hybrid provider. Set
  `MIHOMO_EIP93_KTLS_DEBUG=1` to log successful handoff. Reception remains
  in Go. On older kernels Mihomo keeps its original writer.
* Set `MIHOMO_EIP93_KTLS=off` to keep AF_ALG and disable kernel TLS TX.
  An unset variable or `auto` restores automatic selection. Explicit
  `MIHOMO_EIP93_KTLS=tx` also attempts TX on older kernels, which may
  reject traffic key changes.
* Initial setup failure keeps the original writer active. After handoff
  the kernel handles TX records, including alerts. Mihomo replies to a
  requested KeyUpdate under the old key, then installs the new TX key,
  IV and sequence. Failed replacement closes the connection to prevent
  sending with a stale key.
* Set `MIHOMO_EIP93=off` before starting Mihomo to disable all three paths.

## Build and regression checks

The source archive for 1.19.35 has SHA-256
`bf9a766e66e21297be413bae8a5118e93ecc15dd3ee97b5939c5b33a7fbbbae7`.
The package patches apply with zero fuzz. The overlay generators check
the source layout before modifying a private copy. The templates have a
`.go.in` suffix to keep Go package discovery out of toolchain internals.

With Go 1.27.4 in the patched source directory, build the board tests using

```sh
export GOOS=linux GOARCH=arm64 CGO_ENABLED=0
out="$PWD/.eip93-overlay"
python3 -B tools/eip93/ktls.py --go go --out "$out"
for pkg in crypto/internal/fips140/aes/gcm github.com/metacubex/tls github.com/metacubex/utls
do
  go test -mod=readonly -modfile="$out/eip93.mod" -overlay="$out/overlay.json" \
    -c -o "${pkg##*/}.test" "$pkg"
done
```

On AN7581 with the BSP kTLS patch, run

```sh
./gcm.test -test.run '^TestEIP93'
for test in ./tls.test ./utls.test
do
  EIP93_TEST_TX=1 EIP93_TEST_REKEY=1 "$test" -test.run '^TestEIP93'
  MIHOMO_EIP93_KTLS=off EIP93_TEST_TX=0 "$test"
  MIHOMO_EIP93=off MIHOMO_EIP93_KTLS=tx EIP93_TEST_TX=0 "$test" -test.run '^TestEIP93'
done
```

The HG5382A with Linux 5.4.302 passed the AF_ALG checks for AES-128,
AES-192 and AES-256, in-place operations, invalid tags and AAD, concurrent
use and closed sockets. Both TLS modules passed the record sizing,
sequence handoff, bidirectional data and close alert checks.

## TLS 1.3 KeyUpdate regression on the HG5382A

The 5.4.302 BSP with automatic TX was tested using the installed package
after a firmware upgrade and reboot. With EIP93 and NEON GHASH present,
`/sys/module/tls/parameters/tx_rekey` reported `Y`. An independent OpenSSL
peer verified AES-128-GCM and AES-256-GCM over VLESS and Trojan TCP in
both endpoint roles. Each request required a KeyUpdate reply and a
byte-for-byte round trip of application data through the same connection.
Eight concurrent VLESS streams also passed 64 updates per connection.

For a regression, omit `MIHOMO_EIP93_KTLS`, enable
`MIHOMO_EIP93_KTLS_DEBUG=1` and check for `kTLS TX active`. The values
4865 and 4866 denote TLS 1.3 AES-128-GCM and AES-256-GCM. Request updates
using `SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED)` on the peer, drive
the handshake, then send and read back data. Repeat with
`MIHOMO_EIP93_KTLS=off` and check that the TX activation log is absent.
On a BSP without the rekey parameter, the automatic mode should also
leave the userspace writer active.

## 1.19.33 / Linux 7.3 validation

On 2026-10-31, both package copies built independently with Go 1.27.3.
The resulting OpenWrt package was installed on FiberHome HG5585F CT
(AN7581, Linux 7.3.1). Hardware tests passed for AES-128/192/256,
boundary lengths, in-place buffers, invalid tags, concurrency and safe
closed-socket fallback.

Cross-validation used the official Mihomo 1.19.33 ARM64 release as an
independent ordinary peer (Go 1.26.10). SS AES-256-GCM and Shadowsocks 2022
AES-256-GCM each passed six endpoint combinations: ordinary/ordinary,
ordinary/patched, patched/ordinary, patched/patched and both one-sided
`MIHOMO_EIP93=off` controls. Each case transferred 4 MiB in both directions
with matching SHA256. With the variable unset, patched endpoints activated
automatically: SS runs added 523-909 EIP93 interrupts, SS2022 runs 257-458.
All ordinary and disabled controls added zero. `/sbin/usage` reported the
same cumulative hardware interrupt counter.

These loopback client/server tests prove activation and interoperability,
not throughput gains. Private harnesses, hashes and per-case evidence are
retained under `/tmp/qwrt-mihomo-1.19.33/` on the build host.

## Historical 1.19.32 / Linux 5.4 cross-validation

The ordinary ARM64 and AMD64 peers were built from the pristine archive,
not patched source with acceleration switched off. Ordinary and patched
ARM64 builds both use Go 1.27.1, musl/CGO, `with_gvisor`, ARM64 v8.0 and
UPX compression. The accelerated artifact came from the OpenWrt package.
The independent off-switch test uses that same accelerated binary with
`MIHOMO_EIP93=off`.

The local `eip93-interop.py` validation script, retained with the evidence
listed below, alternates ordinary and accelerated router builds,
then exchanges client/server roles against the ordinary host build. Each
case uploads and downloads 32 MiB through SOCKS and Shadowsocks, verifying
SHA256 at both ends. It asserts activation and IRQ growth for accelerated
runs, and no activation/IRQ growth for software controls. It restores the
CPU governor and removes its own processes/firewall rules. Do not run it
with other EIP93 workloads, which would pollute the counter comparison.
It uses TCP ports 24443–24445 and requires sshpass/SSHPASS, nftables and
already trusted SSH host keys. Keep generated configurations private.

Example after uploading both router binaries:

```sh
python3 /path/to/eip93-interop.py \
  --router root@192.168.0.168 --host-ip 192.168.0.104 \
  --host-binary /path/to/mihomo-plain-amd64 \
  --plain-binary /tmp/mihomo-eip93/mihomo-plain-arm64 \
  --accelerated-binary /tmp/mihomo-eip93/mihomo-accelerated-arm64 \
  --out /path/to/private-test-results
```

Nokia XG-040G-MD, AN7581 at 1.2 GHz, Gigabit LAN, 2026-10-22. Mean Mbps
of two alternating samples; send/receive are from the router's perspective:

| Router role | Shadowsocks AES-256-GCM build | Send | Receive |
| --- | --- | ---: | ---: |
| Client | Pristine | 34.2 | 32.1 |
| Client | EIP93 | 146.0 | 100.0 |
| Server | Pristine | 35.4 | 34.5 |
| Server | EIP93 | 149.1 | 109.5 |

All eight runs and both off-switch controls passed. Accelerated runs added
4104–4105 interrupts each; pristine and off-switch controls added zero.
Every transfer agreed on SHA256:

```
e09320c5b00b34bb704802136c599a95b3996332ba84d7c7f21112b6231b6bd0
```

These are single-stream application payload measurements, not raw AES
throughput or a complete regression of every Mihomo protocol. Local raw
evidence and artifact hashes are under
`/home/lean/Desktop/airoha-5.4-evidence/mihomo-eip93-20261022/`.

Shadowsocks 2022 (`--cipher 2022-blake3-aes-256-gcm --repeats 1`) also
passed the pristine/accelerated cross in both roles plus both off-switch
controls. Single-sample send/receive Mbps:

| Router role | Pristine | EIP93 |
| --- | ---: | ---: |
| Client | 35.9 / 36.2 | 159.0 / 113.0 |
| Server | 35.8 / 35.8 | 154.5 / 120.9 |

Those accelerated runs added 2057 and 2058 interrupts. All software
controls added zero, and all six transfers matched the same SHA256.
