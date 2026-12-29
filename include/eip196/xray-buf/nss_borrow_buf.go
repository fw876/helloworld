// SPDX-License-Identifier: MPL-2.0
package buf

import "sync/atomic"

// BorrowMulti takes ownership of a batch of disjoint slices. The slices must
// remain valid until release is called. No payload is copied; the last Buffer
// release returns the whole batch. Individual Buffer ownership is exclusive,
// while different buffers in the batch may be released concurrently.
func BorrowMulti(parts [][]byte, release func()) MultiBuffer {
	count := 0
	for _, p := range parts {
		if len(p) > 0 {
			count++
		}
	}
	if count == 0 {
		release()
		return nil
	}
	var remaining atomic.Int32
	remaining.Store(int32(count))
	done := func() {
		if remaining.Add(-1) == 0 {
			release()
		}
	}
	// All records already share a mapping lifetime. Allocate their descriptors
	// together as well, avoiding one heap allocation per TLS record.
	mb := make(MultiBuffer, count)
	buffers := make([]Buffer, count)
	i := 0
	for _, p := range parts {
		if len(p) > 0 {
			buffers[i] = Buffer{v: p[:len(p):len(p)], end: int32(len(p)), ownership: borrowed, release: done}
			mb[i] = &buffers[i]
			i++
		}
	}
	return mb
}
