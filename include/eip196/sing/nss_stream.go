// SPDX-License-Identifier: BSD-3-Clause
package bufio

import (
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	N "github.com/metacubex/sing/common/network"
)

type nssStream interface {
	NSSStreamOwner() any
	NSSStreamReady(bool) bool
	NSSBorrowRecords() ([][]byte, func(), error)
	NSSWriteFromReady(func([][]byte) (int, error), func([][]byte)) (bool, error, error)
}

var nssReadEnabled = os.Getenv("EIP196_READ_BORROW") != "0"
var nssWriteEnabled = os.Getenv("EIP196_TX_DIRECT") != "0"

// The normal sing loop already handled cached bytes, replaceable endpoints
// and connection counters. Use only the actual TCP and TLS endpoints.
func nssCopy(dst io.Writer, src io.Reader, reads, writes []N.CountFunc) (bool, int64, error) {
	if tcp, ok := dst.(*net.TCPConn); ok && nssReadEnabled {
		reader, ok := src.(nssStream)
		if !ok || reader.NSSStreamOwner() != src || !reader.NSSStreamReady(true) {
			return false, 0, nil
		}
		var n int64
		for {
			parts, release, readErr := reader.NSSBorrowRecords()
			if release != nil {
				bufs := net.Buffers(parts)
				count, err := bufs.WriteTo(tcp)
				release()
				n += count
				nssCount(count, reads, writes)
				if err != nil {
					return true, n, err
				}
				if len(bufs) > 0 {
					return true, n, io.ErrShortWrite
				}
			}
			if readErr != nil {
				return true, n, readErr
			}
			if release == nil {
				return true, n, io.ErrNoProgress
			}
		}
	}
	tcp, ok := src.(*net.TCPConn)
	if !ok || !nssWriteEnabled {
		return false, 0, nil
	}
	writer, ok := dst.(nssStream)
	if !ok || writer.NSSStreamOwner() != dst || !writer.NSSStreamReady(false) {
		return false, 0, nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return false, 0, nil
	}
	var n int64
	var count int
	read := func(parts [][]byte) (int, error) {
		size, err := nssReadReady(raw, parts)
		count = size
		return size, err
	}
	for {
		count = 0
		handled, rerr, werr := writer.NSSWriteFromReady(read, nil)
		if werr != nil {
			return true, n, werr
		}
		if handled {
			n += int64(count)
			nssCount(int64(count), reads, writes)
			if rerr != nil {
				return true, n, rerr
			}
			continue
		}
		// No data ready. Wait through the regular reader outside the
		// TLS write lock so control records remain live.
		copied, err := CopyExtendedOnce(dst, src, reads, writes)
		n += copied
		if err != nil {
			return true, n, err
		}
	}
}

func nssCount(n int64, reads, writes []N.CountFunc) {
	if n == 0 {
		return
	}
	for _, f := range reads {
		f(n)
	}
	for _, f := range writes {
		f(n)
	}
}

func nssReadReady(raw syscall.RawConn, parts [][]byte) (int, error) {
	if len(parts) == 0 || len(parts) > 16 {
		return 0, syscall.EINVAL
	}
	var vec [16]syscall.Iovec
	for i, p := range parts {
		if len(p) == 0 {
			return 0, syscall.EINVAL
		}
		vec[i].Base = &p[0]
		vec[i].SetLen(len(p))
	}
	n := 0
	var readErr error
	err := raw.Read(func(fd uintptr) bool {
		for {
			count, _, errno := syscall.Syscall(syscall.SYS_READV, fd, uintptr(unsafe.Pointer(&vec[0])), uintptr(len(parts)))
			if errno == syscall.EINTR {
				continue
			}
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
				return true
			}
			if errno != 0 {
				readErr = errno
				return true
			}
			n = int(count)
			if n == 0 {
				readErr = io.EOF
			}
			return true // Never ask netpoll to wait while the TLS writer owns its lock.
		}
	})
	runtime.KeepAlive(parts)
	if err != nil {
		return 0, err
	}
	return n, readErr
}
