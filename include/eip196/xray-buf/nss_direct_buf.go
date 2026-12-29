// SPDX-License-Identifier: MPL-2.0
package buf

import (
	"crypto/cipher"
	"os"
)

var nssDirectCopyEnabled = cipher.NSSRecordsEnabled() && os.Getenv("EIP196_TX_DIRECT") != "0"

// A writer implementing this optional interface consumes at most one batch of
// already-ready plaintext. False means no bytes were consumed. Read and write
// errors are kept separate to preserve Copy's error classification.
type nssReadyCopier interface {
	NSSCopyReadyFrom(Reader, func(MultiBuffer)) (bool, error, error)
}

func (w *BufferedWriter) NSSCopyReadyFrom(reader Reader, observe func(MultiBuffer)) (bool, error, error) {
	w.Lock()
	defer w.Unlock()
	if w.buffered {
		return false, nil, nil
	}
	if direct, ok := w.writer.(nssReadyCopier); ok {
		return direct.NSSCopyReadyFrom(reader, observe)
	}
	return false, nil, nil
}
