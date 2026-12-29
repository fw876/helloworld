# IPQ53xx AES-GCM for Xray-core and Mihomo

The IPQ53xx generic builds use a private Go overlay for TLS 1.2 and TLS 1.3
and their uTLS variants. The build copies only the replaced modules to the
package build directory and uses a private module file. It leaves the SDK,
shared module cache and other targets unchanged.

## Enabling the accelerator

Build the firmware and its modules together. On the QSDK12.5 IPQ53xx
generic target select `kmod-nss-crypto-dmabuf` release 10 or later and
`kmod-qca-nss-eip` release 7 or later. The kernel reserves a private 32 MiB
CMA pool for the module. The application must be able to open
`/dev/nss-crypto-dmabuf`. Keep access restricted to the service.

The process checks for `qcom,ipq5332` in the device tree on startup.
Hardware selection requires Linux arm64, an accessible device, and
negotiated AES-128-GCM or AES-256-GCM with a 12-byte nonce and a 16-byte tag.
FIPS mode and BoringCrypto builds retain their original crypto provider.
No TLS negotiation, certificate, framing or peer change is required.
Non-TLS AEAD users retain Go's native implementation.

The client and server support the following process environment settings.

| Setting | Behavior |
| --- | --- |
| `EIP196_TLS=cpu` | Use the original Go TLS cipher and ordinary stream I/O. |
| `EIP196_TLS=cpu-batch` | Use the new record code with Go AES-GCM and Go memory for comparison. |
| `EIP196_DMA_BATCH=1..16` | Limit the batch and allocation per traffic key. The default is 16. |
| `EIP196_DMA_MIN_BYTES` | Set the minimum ready payload in a batch for a DMA submission. Use 0 to include short records. The default is 16384. |
| `EIP196_TLS_VERIFY=1` | Compare results against Go AES-GCM during testing. This increases CPU usage. |
| `EIP196_TX_DIRECT=0` | Disable direct TCP reads into the outbound TLS slots. |
| `EIP196_READ_BORROW=0` | Disable borrowing authenticated records for downstream writes. |

## Lifetime and fallback

A traffic key owns a 20 KiB input and output slot per record. At 16 slots
a pair of traffic keys uses 1.25 MiB. During a key change both generations
can briefly coexist. If allocation returns ENOMEM the process halves the
batch until one slot remains, then falls back to Go for that direction.
If the module is missing the ordinary software path stays available.

Data is mapped into the process once per key. The DMA ioctl submits record
descriptors and waits for completion. Bulk writes encrypt in place and reads
preserve input for TLS key changes. Ownership of a borrowed output batch
extends to the last consumer. Authentication failures never return plaintext.
The record path never waits for another read to fill a batch. A failed batch
does not send partial ciphertext. The zero-copy boundary is the application
and EIP196. TCP socket transfers and some higher level transports still copy
payloads.

## Checking an image

Run paired tests with unmodified peers, both endpoint roles and each AES-GCM
key size. Compare hashes for both directions, use a separate connection per
case, and include short transfers with immediate close. For a TLS 1.2 test,
pin a single AES-GCM suite at the endpoint. For TLS 1.3 record the negotiated
suite. Repeat with and without CPU verification, and with `EIP196_TLS=cpu`.

Read `/sys/kernel/debug/eip196_dmabuf` before and after each run. For bulk
hardware transfers `encrypt`, `decrypt`, `inplace` and `batches` should
increase. Check the change in `errors` and confirm that `sessions` and
`mapped_bytes` return to their initial values after all connections close.
Small records can stay on the CPU. The kernel module's check program also
tests intentionally invalid tags, so its runs increase the error counter.

The overlay includes Go tests named `TestNSS*` for crypto/cipher, crypto/tls,
the TLS forks and Xray's buffer and TLS adapters. Build tests with the same
`-overlay` and `-modfile` flags as the application. Set
`EIP196_HARDWARE_TEST=1` only on a compatible board with the device loaded.
