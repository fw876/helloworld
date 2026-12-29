// SPDX-License-Identifier: BSD-3-Clause
package tls

// Reject accidental method promotion through transports that wrap TLS and
// may also transform, buffer or account for the bytes above it.
func (c *Conn) NSSStreamOwner() any { return c }

func (c *Conn) NSSStreamReady(read bool) bool {
	if !c.isHandshakeComplete.Load() {
		return false
	}
	hc := &c.out
	if read {
		hc = &c.in
	}
	hc.Lock()
	defer hc.Unlock()
	return nssBatchRecords(hc.cipher) != nil
}
