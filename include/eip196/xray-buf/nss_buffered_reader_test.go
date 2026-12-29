// SPDX-License-Identifier: MPL-2.0
package buf

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type nssLastRecordReader struct {
	last MultiBuffer
	err  error
}

func (r *nssLastRecordReader) ReadMultiBuffer() (MultiBuffer, error) {
	if r.last == nil {
		panic("a pending terminal error was lost")
	}
	mb := r.last
	r.last = nil
	return mb, r.err
}

// A TLS 1.2 Read may deliver a payload and the close notification together.
// Cross from a byte-oriented protocol header to the different body readers.
func TestNSSBufferedReaderLastRecord(t *testing.T) {
	for _, terminal := range []error{io.EOF, io.ErrUnexpectedEOF} {
		for _, body := range []string{"read", "multi", "atmost", "writeto"} {
			t.Run(body+"-"+terminal.Error(), func(t *testing.T) {
				released := 0
				last := BorrowMulti([][]byte{[]byte("abcdef"), []byte("ghijkl")}, func() { released++ })
				r := &BufferedReader{Reader: &nssLastRecordReader{last, terminal}}
				if b, err := r.ReadByte(); err != nil || b != 'a' {
					t.Fatal(b, err)
				}
				var got bytes.Buffer
				var err error
				switch body {
				case "read":
					var p [3]byte
					for err == nil {
						var n int
						n, err = r.Read(p[:])
						got.Write(p[:n])
					}
				case "multi", "atmost":
					for err == nil {
						var mb MultiBuffer
						if body == "multi" {
							mb, err = r.ReadMultiBuffer()
						} else {
							mb, err = r.ReadAtMost(4)
						}
						for _, b := range mb {
							got.Write(b.Bytes())
						}
						ReleaseMulti(mb)
					}
				case "writeto":
					var n int64
					n, err = r.WriteTo(&got)
					if n != 11 {
						t.Fatal(n)
					}
				}
				wantErr := terminal
				if body == "writeto" && terminal == io.EOF {
					wantErr = nil
				}
				if !errors.Is(err, wantErr) || got.String() != "bcdefghijkl" || released != 1 {
					t.Fatalf("body = %q, terminal = %v, releases = %d", got.String(), err, released)
				}
			})
		}
	}
}
