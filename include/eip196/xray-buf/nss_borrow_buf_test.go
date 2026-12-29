// SPDX-License-Identifier: MPL-2.0
package buf

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestNSSBorrowBatchLifetime(t *testing.T) {
	var calls atomic.Int32
	parts := [][]byte{[]byte("first"), nil, []byte("second")}
	mb := BorrowMulti(parts, func() { calls.Add(1) })
	if &mb[0].Bytes()[0] != &parts[0][0] {
		t.Fatal("payload copied")
	}
	rest, first := SplitFirst(mb)
	first.Release()
	first.Release()
	if calls.Load() != 0 {
		t.Fatal("batch released early")
	}
	var wg sync.WaitGroup
	for _, b := range rest {
		wg.Add(1)
		go func(b *Buffer) { defer wg.Done(); b.Release() }(b)
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("batch release count", calls.Load())
	}
	BorrowMulti(nil, func() { calls.Add(1) })
	if calls.Load() != 2 {
		t.Fatal("empty batch leaked")
	}
}

type nssFailWriter struct{}

func (nssFailWriter) Write(p []byte) (int, error) { return 0, errors.New("closed") }
func TestNSSBorrowWriterFailure(t *testing.T) {
	released := 0
	mb := BorrowMulti([][]byte{[]byte("first"), []byte("second")}, func() { released++ })
	w := BufferToBytesWriter{Writer: nssFailWriter{}}
	if w.WriteMultiBuffer(mb) == nil || released != 1 {
		t.Fatal("failed send leaked", released)
	}
}
func TestNSSBorrowSplitAndSend(t *testing.T) {
	released := 0
	mb := BorrowMulti([][]byte{[]byte("first"), []byte("second")}, func() { released++ })
	rest, head := SplitSize(mb, 3)
	if released != 0 {
		t.Fatal("split released storage")
	}
	var out bytes.Buffer
	w := BufferToBytesWriter{Writer: &out}
	if err := w.WriteMultiBuffer(head); err != nil {
		t.Fatal(err)
	}
	if released != 0 {
		t.Fatal("partial batch released")
	}
	if err := w.WriteMultiBuffer(rest); err != nil {
		t.Fatal(err)
	}
	if released != 1 || out.String() != "firstsecond" {
		t.Fatal("stream or release", out.String(), released)
	}
}

func TestNSSBorrowSplitLargeRecord(t *testing.T) {
	released := 0
	want := bytes.Repeat([]byte{71}, 16384)
	mb := BorrowMulti([][]byte{want}, func() { released++ })
	rest, head := SplitSize(mb, 12000)
	if head.Len() != 12000 || rest.Len() != 4384 {
		t.Fatal("large split length")
	}
	got := append([]byte(nil), head[0].Bytes()...)
	got = append(got, rest[0].Bytes()...)
	if !bytes.Equal(got, want) {
		t.Fatal("split corrupted stream")
	}
	ReleaseMulti(head)
	ReleaseMulti(rest)
	if released != 1 {
		t.Fatal("split leaked mapping")
	}
}

func BenchmarkNSSBorrowMulti(b *testing.B) {
	for _, count := range []int{1, 4, 16} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			parts := make([][]byte, count)
			for i := range parts {
				parts[i] = make([]byte, 16384)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ReleaseMulti(BorrowMulti(parts, func() {}))
			}
		})
	}
}
