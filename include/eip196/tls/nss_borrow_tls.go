//go:build go1.21

// Copyright 2026. SPDX-License-Identifier: BSD-3-Clause
package tls

import (
	"io"
	"net"
	"os"
	"sync"
)

// A lease pins both the mapping and its contents. Close cancels readers waiting
// for reuse, but only the consumer may drop the mapping reference.
var nssBorrowCond = os.Getenv("EIP196_BORROW_NOTIFY") != "channel"

type nssReadLease struct {
	cond     *sync.Cond
	done     chan struct{}
	canceled chan struct{}
}

// Called with c.in held. Never hold the input lock while waiting for a consumer:
// Close must be able to cancel this wait and release the connection's own pin.
func (c *Conn) nssWaitReadLease() error {
	for c.nssReadLease != nil {
		lease := c.nssReadLease
		if lease.cond != nil {
			lease.cond.Wait()
			if c.activeCall.Load()&1 != 0 {
				return net.ErrClosed
			}
			continue
		}
		c.in.Unlock()
		select {
		case <-lease.done:
		case <-lease.canceled:
		}
		c.in.Lock()
		if c.activeCall.Load()&1 != 0 {
			return net.ErrClosed
		}
		if c.nssReadLease == lease {
			c.nssReadLease = nil
		}
	}
	return nil
}

type nssCaptureRecord struct{ data []byte }

func (w *nssCaptureRecord) Write(p []byte) (int, error) { w.data = p; return len(p), nil }

// NSSBorrowRecords returns authenticated application records without copying
// their payload. The caller must release the entire batch before reading again.
// Only records already decrypted by the same NSS request batch are included.
// TLS control messages, key changes and the next DMA submission wait for release.
func (c *Conn) NSSBorrowRecords() ([][]byte, func(), error) {
	if err := c.Handshake(); err != nil {
		return nil, nil, err
	}
	c.in.Lock()
	defer c.in.Unlock()
	if err := c.nssWaitReadLease(); err != nil {
		return nil, nil, err
	}
	for c.input.Len() == 0 {
		if err := c.readRecord(); err != nil {
			return nil, nil, err
		}
		for c.hand.Len() > 0 {
			if err := c.handlePostHandshakeMessage(); err != nil {
				return nil, nil, err
			}
		}
	}
	// A negotiated non-NSS cipher retains normal copying semantics.
	if c.nssReadOwner == nil {
		p := make([]byte, c.input.Len())
		_, err := io.ReadFull(&c.input, p)
		return [][]byte{p}, func() {}, err
	}
	_, _, unpin := c.nssReadOwner.NSSRecordBuffers()
	if unpin == nil {
		return nil, nil, net.ErrClosed
	}
	parts := make([][]byte, 0, 16)
	var readErr error
	for {
		var capture nssCaptureRecord
		_, _ = c.input.WriteTo(&capture)
		if len(capture.data) > 0 {
			parts = append(parts, capture.data[:len(capture.data):len(capture.data)])
		}
		if len(parts) == 16 || !c.nssReadyApplicationRecord() {
			break
		}
		if readErr = c.readRecord(); readErr != nil {
			break
		}
	}
	lease := &nssReadLease{}
	if nssBorrowCond {
		if c.nssReadNotify == nil {
			c.nssReadNotify = sync.NewCond(&c.in.Mutex)
		}
		lease.cond = c.nssReadNotify
	} else {
		lease.done = make(chan struct{})
		lease.canceled = make(chan struct{})
	}
	c.nssReadLease = lease
	var once sync.Once
	return parts, func() {
		once.Do(func() {
			if lease.cond == nil {
				unpin()
				close(lease.done)
				return
			}
			c.in.Lock()
			unpin()
			if c.nssReadLease == lease {
				c.nssReadLease = nil
			}
			lease.cond.Broadcast()
			c.in.Unlock()
		})
	}, readErr
}
