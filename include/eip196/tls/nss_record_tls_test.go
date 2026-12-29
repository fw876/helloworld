//go:build go1.21

// Copyright 2026. SPDX-License-Identifier: BSD-3-Clause
package tls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

type mappedTestAEAD struct {
	cpu           cipher.AEAD
	input, output []byte
	borrowers     int
	closed        bool
}

func newMappedTestAEAD(t *testing.T) *mappedTestAEAD {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	cpu, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return &mappedTestAEAD{cpu: cpu, input: make([]byte, 32768), output: make([]byte, 32768)}
}
func (g *mappedTestAEAD) NonceSize() int { return 12 }
func (g *mappedTestAEAD) Overhead() int  { return 16 }
func (g *mappedTestAEAD) Seal([]byte, []byte, []byte, []byte) []byte {
	panic("generic Seal bypassed mapped record API")
}
func (g *mappedTestAEAD) Open([]byte, []byte, []byte, []byte) ([]byte, error) {
	panic("generic Open bypassed mapped record API")
}
func (g *mappedTestAEAD) Close() {
	g.closed = true
	if g.borrowers == 0 {
		clear(g.input)
		clear(g.output)
	}
}
func (g *mappedTestAEAD) NSSRecordBuffers() ([]byte, []byte, func()) {
	g.borrowers++
	var once sync.Once
	return g.input, g.output, func() {
		once.Do(func() {
			g.borrowers--
			if g.closed && g.borrowers == 0 {
				clear(g.input)
				clear(g.output)
			}
		})
	}
}
func (g *mappedTestAEAD) NSSSealRecord(prefix, nonce, plain, aad []byte) ([]byte, error) {
	off := len(prefix)
	if len(plain) > 0 && &plain[0] != &g.input[off] {
		panic("encryption did not use mapped input")
	}
	copy(g.output, prefix)
	return g.cpu.Seal(g.output[:off], nonce, plain, aad), nil
}
func (g *mappedTestAEAD) NSSOpenRecord(nonce, encrypted, aad []byte) ([]byte, error) {
	if len(encrypted) > 0 && &encrypted[0] != &g.input[len(aad)] {
		panic("decryption did not use mapped input")
	}
	return g.cpu.Open(g.output[:0], nonce, encrypted, aad)
}
func TestNSSMappedRecords(t *testing.T) {
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		tx, rx := newMappedTestAEAD(t), newMappedTestAEAD(t)
		out, in := halfConn{version: version}, halfConn{version: version}
		if version == VersionTLS12 {
			out.cipher = &prefixNonceAEAD{aead: tx}
			in.cipher = &prefixNonceAEAD{aead: rx}
		} else {
			out.cipher = &xorNonceAEAD{aead: tx}
			in.cipher = &xorNonceAEAD{aead: rx}
		}
		for _, size := range []int{1, 4096, 16384, 31} {
			plain := bytes.Repeat([]byte{byte(size)}, size)
			header := tx.input[:5]
			copy(header, []byte{23, 3, 3, byte(size >> 8), byte(size)})
			encrypted, err := out.encrypt(header, plain, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			copy(rx.input, encrypted)
			opened, typ, err := in.decrypt(rx.input[:len(encrypted)])
			if err != nil || typ != recordTypeApplicationData || !bytes.Equal(opened, plain) {
				t.Fatalf("TLS %x size %d: typ %d err %v", version, size, typ, err)
			}
		}
	}
}
func TestNSSMappedKeyChangeRetainsPrefetch(t *testing.T) {
	old, next := newMappedTestAEAD(t), newMappedTestAEAD(t)
	c := &Conn{}
	c.in.cipher = &xorNonceAEAD{aead: old}
	c.nssPrepareInput()
	want := []byte("prefetched next-key record")
	copy(old.input, want)
	c.rawInput = *bytes.NewBuffer(old.input[:len(want)])
	old.Close()
	if old.borrowers != 1 || !bytes.Equal(c.rawInput.Bytes(), want) {
		t.Fatal("old mapping released while prefetched data is live")
	}
	c.in.cipher = &xorNonceAEAD{aead: next}
	c.nssPrepareInput()
	if old.borrowers != 0 || next.borrowers != 1 || !bytes.Equal(c.rawInput.Bytes(), want) {
		t.Fatal("key change lost prefetched data")
	}
	c.nssReleaseInput()
	if next.borrowers != 0 {
		t.Fatal("mapping reference leaked")
	}
}
func TestNSSMappedSocketReadAndCompaction(t *testing.T) {
	g := newMappedTestAEAD(t)
	c := &Conn{}
	c.in.cipher = &xorNonceAEAD{aead: g}
	c.nssPrepareInput()
	defer c.nssReleaseInput()
	// Consume most of a large read so bytes.Buffer would otherwise grow away
	// from its mapped allocation. Ensure refill compacts within the same slot.
	data := bytes.Repeat([]byte{0x73}, 30000)
	if err := c.readFromUntil(bytes.NewReader(data), 30000); err != nil {
		t.Fatal(err)
	}
	c.rawInput.Next(20000)
	tail := bytes.Repeat([]byte{0x41}, 8000)
	if err := c.readFromUntil(bytes.NewReader(tail), 18000); err != nil {
		t.Fatal(err)
	}
	got := c.rawInput.Bytes()
	if &got[0] != &g.input[0] || !bytes.Equal(got[:10000], data[:10000]) || !bytes.Equal(got[10000:], tail) {
		t.Fatal("refill lost mapped storage or changed bytes")
	}
	if err := c.readFromUntil(bytes.NewReader(nil), len(got)+1); err != io.ErrUnexpectedEOF {
		t.Fatalf("unexpected EOF behavior: %v", err)
	}
}

type batchMappedRequest struct{ nonce, plain, aad, out []byte }
type batchMappedTestAEAD struct {
	*mappedTestAEAD
	queued       bool
	requests     []batchMappedRequest
	seals, opens []int
}

func newBatchMappedTestAEAD(t *testing.T) *batchMappedTestAEAD {
	g := newMappedTestAEAD(t)
	g.input = make([]byte, 4*32768)
	g.output = make([]byte, 4*32768)
	return &batchMappedTestAEAD{mappedTestAEAD: g}
}
func (g *batchMappedTestAEAD) NSSBatchSize() int                 { return 4 }
func (g *batchMappedTestAEAD) NSSBeginRecordBatch() (int, error) { g.queued = true; return 4, nil }
func (g *batchMappedTestAEAD) NSSAbortRecordBatch()              { g.queued = false; g.requests = nil }
func (g *batchMappedTestAEAD) NSSSealRecord(prefix, nonce, plain, aad []byte) ([]byte, error) {
	slot := len(g.requests)
	out := g.output[slot*32768 : slot*32768+len(prefix)+len(plain)+16]
	copy(out, prefix)
	g.requests = append(g.requests, batchMappedRequest{append([]byte(nil), nonce...), plain, append([]byte(nil), aad...), out})
	return out, nil
}
func (g *batchMappedTestAEAD) NSSFlushRecordBatch() error {
	g.seals = append(g.seals, len(g.requests))
	for _, r := range g.requests {
		g.cpu.Seal(r.out[:len(r.aad)], r.nonce, r.plain, r.aad)
	}
	g.requests = nil
	return nil
}
func (g *batchMappedTestAEAD) NSSOpenRecord(nonce, input, aad []byte) ([]byte, error) {
	return g.cpu.Open(g.output[:0], nonce, input, aad)
}
func (g *batchMappedTestAEAD) NSSOpenRecords(nonces [][12]byte, inputs, aads [][]byte) ([][]byte, []error) {
	g.opens = append(g.opens, len(inputs))
	out := make([][]byte, len(inputs))
	errs := make([]error, len(inputs))
	for i := range inputs {
		out[i], errs[i] = g.cpu.Open(g.output[i*32768:i*32768], nonces[i][:], inputs[i], aads[i])
	}
	return out, errs
}

type batchWireConn struct {
	net.Conn
	bytes.Buffer
}

func (c *batchWireConn) Write(p []byte) (int, error) { return c.Buffer.Write(p) }
func (c *batchWireConn) Read(p []byte) (int, error)  { return c.Buffer.Read(p) }
func batchHalf(version uint16, g *batchMappedTestAEAD) halfConn {
	if version == VersionTLS12 {
		return halfConn{version: version, cipher: &prefixNonceAEAD{aead: g}}
	}
	return halfConn{version: version, cipher: &xorNonceAEAD{aead: g}}
}

func TestNSSBatchRecordsRoundTrip(t *testing.T) {
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		tx, rx := newBatchMappedTestAEAD(t), newBatchMappedTestAEAD(t)
		wire := &batchWireConn{}
		writer := &Conn{conn: wire, vers: version, config: &Config{DynamicRecordSizingDisabled: true}, out: batchHalf(version, tx)}
		plain := bytes.Repeat([]byte("multi record batch"), 6000)
		writer.isHandshakeComplete.Store(true)
		parts := [][]byte{nil, plain[:7], plain[7:8200], nil, plain[8200:32769], plain[32769:]}
		n, err := writer.NSSWriteBuffers(parts)
		if err != nil || n != len(plain) {
			t.Fatalf("write %d %v", n, err)
		}
		if len(tx.seals) != 2 || tx.seals[0] != 4 || tx.seals[1] != 3 {
			t.Fatalf("unexpected seal batches %v", tx.seals)
		}
		reader := &Conn{vers: version, in: batchHalf(version, rx)}
		reader.nssPrepareInput()
		defer reader.nssReleaseInput()
		copy(rx.input, wire.Bytes())
		reader.rawInput = *bytes.NewBuffer(rx.input[:wire.Len()])
		var got []byte
		for reader.rawInput.Len() > 0 {
			reader.nssPrefetchRecords()
			header := reader.rawInput.Bytes()[:5]
			size := int(header[3])<<8 | int(header[4])
			record := reader.rawInput.Next(5 + size)
			p, typ, err := reader.in.decrypt(record)
			if err != nil || typ != recordTypeApplicationData {
				t.Fatalf("TLS %x open: %v %v", version, typ, err)
			}
			got = append(got, p...)
		}
		if !bytes.Equal(got, plain) {
			t.Fatal("batched stream differs")
		}
		if len(rx.opens) != 2 || rx.opens[0] != 4 || rx.opens[1] != 3 {
			t.Fatalf("unexpected open batches %v", rx.opens)
		}
	}
}
func TestNSSBatchRejectsCorruptLaterRecord(t *testing.T) {
	tx, rx := newBatchMappedTestAEAD(t), newBatchMappedTestAEAD(t)
	wire := &batchWireConn{}
	writer := &Conn{conn: wire, vers: VersionTLS13, config: &Config{DynamicRecordSizingDisabled: true}, out: batchHalf(VersionTLS13, tx)}
	_, err := writer.writeRecordLocked(recordTypeApplicationData, make([]byte, 32768))
	if err != nil {
		t.Fatal(err)
	}
	reader := &Conn{vers: VersionTLS13, in: batchHalf(VersionTLS13, rx)}
	reader.nssPrepareInput()
	defer reader.nssReleaseInput()
	copy(rx.input, wire.Bytes())
	rx.input[wire.Len()-1] ^= 1
	reader.rawInput = *bytes.NewBuffer(rx.input[:wire.Len()])
	reader.nssPrefetchRecords()
	for i := 0; i < 2; i++ {
		b := reader.rawInput.Bytes()
		n := int(b[3])<<8 | int(b[4])
		_, _, err := reader.in.decrypt(reader.rawInput.Next(n + 5))
		if (err != nil) != (i == 1) {
			t.Fatalf("record %d authentication result: %v", i, err)
		}
	}
	if reader.in.seq[7] != 1 {
		t.Fatal("failed record advanced sequence")
	}
}
func TestNSSBatchKeyChangeInvalidatesLookahead(t *testing.T) {
	old, next := newBatchMappedTestAEAD(t), newBatchMappedTestAEAD(t)
	c := &Conn{vers: VersionTLS13, in: batchHalf(VersionTLS13, old)}
	c.nssPrepareInput()
	wire := []byte("unconsumed next-key ciphertext")
	copy(old.input, wire)
	c.rawInput = *bytes.NewBuffer(old.input[:len(wire)])
	c.in.nssPrefetched = []nssPrefetchedRecord{{input: old.input, plain: old.output, err: io.ErrUnexpectedEOF}}
	old.Close()
	c.in.cipher = &xorNonceAEAD{aead: next}
	c.nssPrepareInput()
	defer c.nssReleaseInput()
	if len(c.in.nssPrefetched) != 0 || !bytes.Equal(c.rawInput.Bytes(), wire) || old.borrowers != 0 {
		t.Fatal("stale key cache or lost ciphertext")
	}
}

func TestNSSBatchRetriesPrefetchAfterTrafficKeyUpdate(t *testing.T) {
	old, next := newBatchMappedTestAEAD(t), newBatchMappedTestAEAD(t)
	block, err := aes.NewCipher(bytes.Repeat([]byte{1}, 16))
	if err != nil {
		t.Fatal(err)
	}
	next.cpu, err = cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	record := func(g cipher.AEAD, plain []byte, typ byte) []byte {
		p := append(append([]byte(nil), plain...), typ)
		n := len(p) + 16
		header := []byte{23, 3, 3, byte(n >> 8), byte(n)}
		return g.Seal(header, make([]byte, 12), p, header)
	}
	update := []byte{24, 0, 0, 1, 0}
	first := record(old.cpu, update, 22)
	second := record(next.cpu, []byte("new key payload"), 23)
	c := &Conn{vers: VersionTLS13, in: batchHalf(VersionTLS13, old)}
	c.nssPrepareInput()
	n := copy(old.input, first)
	n += copy(old.input[n:], second)
	c.rawInput = *bytes.NewBuffer(old.input[:n])
	c.nssPrefetchRecords()
	if len(c.in.nssPrefetched) != 2 || c.in.nssPrefetched[1].err == nil {
		t.Fatal("lookahead should reject the next traffic key")
	}
	p, typ, err := c.in.decrypt(c.rawInput.Next(len(first)))
	if err != nil || typ != recordTypeHandshake || !bytes.Equal(p, update) {
		t.Fatalf("key update record %v %v", typ, err)
	}
	old.Close()
	c.in.cipher = &xorNonceAEAD{aead: next}
	c.in.seq = [8]byte{}
	c.nssPrepareInput()
	defer c.nssReleaseInput()
	if !bytes.Equal(c.rawInput.Bytes(), second) {
		t.Fatal("speculative decrypt changed future ciphertext")
	}
	p, typ, err = c.in.decrypt(c.rawInput.Next(len(second)))
	if err != nil || typ != recordTypeApplicationData || string(p) != "new key payload" {
		t.Fatalf("new-key retry %v %v %q", typ, err, p)
	}
}

type nssNoReadConn struct {
	net.Conn
	reads int
}

func (c *nssNoReadConn) Read([]byte) (int, error)    { c.reads++; return 0, io.ErrUnexpectedEOF }
func (c *nssNoReadConn) Write(p []byte) (int, error) { return len(p), nil }

func nssBufferedReader(t *testing.T, version uint16, plain []byte) (*Conn, *nssNoReadConn) {
	t.Helper()
	tx, rx := newBatchMappedTestAEAD(t), newBatchMappedTestAEAD(t)
	wire := &batchWireConn{}
	writer := &Conn{conn: wire, vers: version, config: &Config{DynamicRecordSizingDisabled: true}, out: batchHalf(version, tx)}
	writer.isHandshakeComplete.Store(true)
	if _, err := writer.NSSWriteBuffers([][]byte{plain}); err != nil {
		t.Fatal(err)
	}
	conn := &nssNoReadConn{}
	reader := &Conn{conn: conn, vers: version, haveVers: true, config: &Config{}, in: batchHalf(version, rx)}
	reader.isHandshakeComplete.Store(true)
	reader.nssPrepareInput()
	copy(rx.input, wire.Bytes())
	reader.rawInput = *bytes.NewBuffer(rx.input[:wire.Len()])
	t.Cleanup(reader.nssReleaseInput)
	return reader, conn
}
func TestNSSReadBufferedRecords(t *testing.T) {
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		plain := bytes.Repeat([]byte("read-batch"), 7200)
		reader, wire := nssBufferedReader(t, version, plain)
		var got []byte
		for len(got) < len(plain) {
			parts := [][]byte{make([]byte, 3), nil, make([]byte, 8192), make([]byte, 65536)}
			n, err := reader.NSSReadBuffers(parts)
			if err != nil || n == 0 {
				t.Fatalf("version %x: read %d %v", version, n, err)
			}
			for _, p := range parts {
				if len(p) > n {
					p = p[:n]
				}
				got = append(got, p...)
				n -= len(p)
			}
		}
		if !bytes.Equal(got, plain) || wire.reads != 0 {
			t.Fatalf("changed stream or extra socket reads: %d", wire.reads)
		}
	}
}
func TestNSSReadBufferedRejectsLaterCorruption(t *testing.T) {
	reader, wire := nssBufferedReader(t, VersionTLS13, bytes.Repeat([]byte{7}, 32768))
	raw := reader.rawInput.Bytes()
	raw[len(raw)-1] ^= 1
	out := make([]byte, 65536)
	n, err := reader.NSSReadBuffers([][]byte{out})
	if n != 16384 || err != nil {
		t.Fatalf("valid first record: %d %v", n, err)
	}
	n, err = reader.NSSReadBuffers([][]byte{out})
	if n != 0 || err == nil || wire.reads != 0 {
		t.Fatalf("bad tag escaped or socket read: %d %v %d", n, err, wire.reads)
	}
}
func TestNSSReadReadyStopsAtControlOrEmpty(t *testing.T) {
	for _, plain := range [][]byte{nil, {23}, {0, 0}, {1, 22}, {1, 21}, {1, 23, 0, 0}} {
		c := &Conn{vers: VersionTLS13}
		wire := []byte{23, 3, 3, 0, 16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		c.rawInput.Write(wire)
		c.in.nssPrefetched = []nssPrefetchedRecord{{input: c.rawInput.Bytes()[5:], plain: plain}}
		want := bytes.Equal(plain, []byte{1, 23, 0, 0})
		if got := c.nssReadyApplicationRecord(); got != want {
			t.Fatalf("plain %x readiness %v", plain, got)
		}
	}
}

func TestNSSBorrowRecords(t *testing.T) {
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		plain := bytes.Repeat([]byte("borrow"), 10000)
		reader, wire := nssBufferedReader(t, version, plain)
		parts, release, err := reader.NSSBorrowRecords()
		if err != nil || release == nil {
			t.Fatal(err)
		}
		got := bytes.Join(parts, nil)
		if !bytes.Equal(got, plain) || wire.reads != 0 {
			t.Fatal("changed data or extra socket read")
		}
		// Verify the exported slice aliases the backend's output, not a heap copy.
		_, output, unpin := reader.nssReadOwner.NSSRecordBuffers()
		found := false
		for i := range output {
			if &output[i] == &parts[0][0] {
				found = true
				break
			}
		}
		unpin()
		if !found {
			t.Fatal("borrowed output was copied")
		}
		release()
		release()
		reader.in.Lock()
		if err := reader.nssWaitReadLease(); err != nil {
			t.Fatal(err)
		}
		reader.in.Unlock()
	}
}
func TestNSSBorrowRejectsLaterCorruption(t *testing.T) {
	reader, _ := nssBufferedReader(t, VersionTLS13, bytes.Repeat([]byte{7}, 32768))
	raw := reader.rawInput.Bytes()
	raw[len(raw)-1] ^= 1
	parts, release, err := reader.NSSBorrowRecords()
	if err != nil || len(parts) != 1 || len(parts[0]) != 16384 {
		t.Fatal("bad first batch", err)
	}
	release()
	parts, release, err = reader.NSSBorrowRecords()
	if err == nil || len(parts) != 0 || release != nil {
		t.Fatal("bad tag escaped")
	}
}
func TestNSSBorrowCloseKeepsConsumerAlive(t *testing.T) {
	reader, _ := nssBufferedReader(t, VersionTLS13, []byte("retained plaintext"))
	parts, release, err := reader.NSSBorrowRecords()
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		reader.in.Lock()
		close(started)
		err := reader.nssWaitReadLease()
		reader.in.Unlock()
		finished <- err
	}()
	<-started
	reader.activeCall.Store(1)
	reader.in.Lock()
	closeNSSCipher(reader.in.cipher)
	reader.nssReleaseInput()
	reader.in.Unlock()
	if err := <-finished; err != net.ErrClosed {
		t.Fatal("wait not canceled", err)
	}
	if string(parts[0]) != "retained plaintext" {
		t.Fatal("close invalidated borrowed data")
	}
	release()
	release()
}

func TestNSSBorrowBlocksReuseUntilRelease(t *testing.T) {
	reader, _ := nssBufferedReader(t, VersionTLS13, []byte("leased"))
	parts, release, err := reader.NSSBorrowRecords()
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		reader.in.Lock()
		close(started)
		err := reader.nssWaitReadLease()
		reader.in.Unlock()
		finished <- err
	}()
	<-started
	// Acquiring this lock proves the waiter has dropped it to await the lease.
	reader.in.Lock()
	select {
	case <-finished:
		t.Fatal("reuse allowed before consumer release")
	default:
	}
	if string(parts[0]) != "leased" {
		t.Fatal("leased payload changed")
	}
	reader.in.Unlock()
	release()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

func TestNSSWriteFromReady(t *testing.T) {
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		for _, fixed := range []bool{false, true} {
			tx, rx := newBatchMappedTestAEAD(t), newBatchMappedTestAEAD(t)
			wire := &batchWireConn{}
			writer := &Conn{conn: wire, vers: version, config: &Config{DynamicRecordSizingDisabled: fixed}, out: batchHalf(version, tx)}
			writer.isHandshakeComplete.Store(true)
			packets := writer.packetsSent
			handled, rerr, werr := writer.NSSWriteFromReady(func([][]byte) (int, error) { return 0, nil }, nil)
			if handled || rerr != nil || werr != nil || writer.packetsSent != packets || wire.Len() != 0 {
				t.Fatal("empty ready read changed writer")
			}
			var want []byte
			observed := false
			handled, rerr, werr = writer.NSSWriteFromReady(func(parts [][]byte) (int, error) {
				n := 0
				for i, p := range parts {
					if i == len(parts)-1 {
						p = p[:len(p)/2]
					}
					for j := range p {
						p[j] = byte(n + j)
					}
					want = append(want, p...)
					n += len(p)
				}
				return n, io.EOF
			}, func(parts [][]byte) {
				observed = true
				if !bytes.Equal(bytes.Join(parts, nil), want) {
					t.Fatal("plaintext observation changed")
				}
			})
			if !handled || rerr != io.EOF || werr != nil || !observed {
				t.Fatalf("ready read: %v %v %v", handled, rerr, werr)
			}
			in := batchHalf(version, rx)
			var got []byte
			for wire.Len() > 0 {
				raw := wire.Bytes()
				size := 5 + (int(raw[3]) << 8) + int(raw[4])
				record := wire.Next(size)
				copy(rx.input, record)
				plain, kind, err := in.decrypt(rx.input[:size])
				if err != nil || kind != recordTypeApplicationData {
					t.Fatal("direct ciphertext", kind, err)
				}
				got = append(got, plain...)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("direct plaintext changed")
			}
			if tx.borrowers != 0 || tx.queued {
				t.Fatal("direct input lease leaked")
			}
			writer.activeCall.Store(1)
			handled, _, werr = writer.NSSWriteFromReady(func([][]byte) (int, error) { t.Fatal("read after close"); return 0, nil }, nil)
			if !handled || werr != net.ErrClosed {
				t.Fatal("close ignored")
			}
		}
	}
}

func TestNSSDirectRechecksHandshakeAfterWriteLock(t *testing.T) {
	c := &Conn{conn: &batchWireConn{}, vers: VersionTLS13, config: &Config{}, out: batchHalf(VersionTLS13, newBatchMappedTestAEAD(t))}
	c.isHandshakeComplete.Store(true)
	c.out.Lock()
	done := make(chan bool, 1)
	go func() {
		handled, rerr, werr := c.NSSWriteFromReady(func([][]byte) (int, error) { t.Error("read during renegotiation"); return 0, nil }, nil)
		done <- (!handled && rerr == nil && werr == nil)
	}()
	until := time.Now().Add(time.Second)
	for c.activeCall.Load() == 0 && time.Now().Before(until) {
		runtime.Gosched()
	}
	if c.activeCall.Load() == 0 {
		c.out.Unlock()
		t.Fatal("writer did not enter")
	}
	c.isHandshakeComplete.Store(false)
	c.out.Unlock()
	if !<-done {
		t.Fatal("handshake state not rechecked")
	}
}
