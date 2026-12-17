package httpstream

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice"
)

// FuzzReaderChunkedAcrossReads: how the bytes are cut into reads is the
// network's choice, never the client's meaning. The same bytes delivered in
// one read and in reads of fuzzer-chosen sizes must yield the same requests
// — method, target, body — and end the same way. What it reaches that
// FuzzParseRequest's byte-at-a-time check does not: the reader's own state
// between reads, pipelined requests, and the chunk walk's saved offset
// surviving the buffer compaction under it (chunkProgress).
func FuzzReaderChunkedAcrossReads(f *testing.F) {
	chunked := "POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
	f.Add([]byte(chunked+"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"), []byte{1, 7, 3})
	pipelined := []byte("GET /a HTTP/1.1\r\nHost: h\r\n\r\n" + chunked + "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\nGET /c HTTP/1.1\r\nHost: h\r\n\r\n")
	f.Add(pipelined, []byte{30, 2, 9})
	// The first read ends inside the chunked body behind a whole request:
	// its walk is saved, then the whole request is consumed under it.
	f.Add(pipelined, []byte{93, 4})
	f.Add([]byte(chunked+"a;ext=1\r\n0123456789\r\n0\r\nTrailer: t\r\n\r\n"), []byte{1})
	f.Add([]byte("POST /l HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\nbody"), []byte{50, 1})
	f.Add([]byte(chunked+"5\r\nhel"), []byte{60})                // cut short: the same refusal either way
	f.Add([]byte(chunked+"zz\r\nhello\r\n0\r\n\r\n"), []byte{2}) // a bad size line

	cfg := Config{BodyDelivery: BodyWhole, ReadTimeout: time.Minute}.mustResolve()
	f.Fuzz(func(t *testing.T, data, cuts []byte) {
		if len(data) > 8<<10 {
			return
		}
		whole, wholeErr := readThrough(&piecesConn{data: data}, cfg)
		cut, cutErr := readThrough(&piecesConn{data: data, cuts: cuts}, cfg)
		if len(whole) != len(cut) {
			t.Fatalf("%d requests in one read, %d across reads %v", len(whole), len(cut), cuts)
		}
		for i := range whole {
			if whole[i] != cut[i] {
				t.Fatalf("request %d: %q in one read, %q across reads %v", i, whole[i], cut[i], cuts)
			}
		}
		if (wholeErr == nil) != (cutErr == nil) || (wholeErr != nil && wholeErr.Error() != cutErr.Error()) {
			t.Fatalf("ended with %v in one read, %v across reads %v", wholeErr, cutErr, cuts)
		}
	})
}

// FuzzReaderStreamedBody: BodyDelivery chooses how a body is handed over, not
// what it is. The same bytes, read whole under BodyWhole and cut into reads of
// fuzzer-chosen sizes under BodyStreamed, must yield the same requests — head,
// body, trailers — and end with the same status. The two decode a chunked
// body with two state machines, walkChunks and bodyStream.step; the bounds
// are small so that the fuzzer reaches them.
func FuzzReaderStreamedBody(f *testing.F) {
	const chunked = "POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
	const length = "POST /l HTTP/1.1\r\nHost: h\r\nContent-Length: "
	const next = "GET /next HTTP/1.1\r\nHost: h\r\n\r\n"
	atHead := byte(len(chunked)) // the first read ends with the head
	f.Add([]byte(chunked+"5\r\nhello\r\n6;e=1\r\n world\r\n0\r\nT: v\r\nU: w\r\n\r\n"+next), []byte{atHead, 7, 3})
	f.Add([]byte(chunked+"5\r\nhello\r\n0\r\n\r\n"+next), []byte{1})
	f.Add([]byte(length+"4\r\nExpect: 100-continue\r\n\r\nbody"+next), []byte{80, 2})
	f.Add([]byte(length+"9\r\n\r\nbody"), []byte{60, 1})                                           // cut short
	f.Add([]byte(chunked+"5\r\nhel"), []byte{atHead})                                              // cut short
	f.Add([]byte(chunked+"5\r\nhelloXX0\r\n\r\n"), []byte{atHead, 4})                              // no CRLF after the data
	f.Add([]byte(chunked+"zz\r\nhello\r\n0\r\n\r\n"), []byte{atHead})                              // a bad size line
	f.Add([]byte(chunked+"0\r\nTransfer-Encoding: chunked\r\n\r\n"), []byte{atHead})               // a refused trailer
	f.Add([]byte(chunked+"300\r\n"+strings.Repeat("x", 0x300)+"\r\n200\r\n"), []byte{atHead, 200}) // over the body bound
	f.Add([]byte(chunked+"0\r\nT: "+strings.Repeat("x", 600)+"\r\n\r\n"), []byte{atHead, 100})     // over the trailer bound

	whole := Config{
		BodyDelivery: BodyWhole, MaxBodyBytes: 1 << 10, MaxHeaderBytes: 512, MaxHeaders: 8,
		ReadTimeout: time.Minute,
	}
	streamed := whole
	streamed.BodyDelivery = BodyStreamed
	wholeCfg, streamedCfg := whole.mustResolve(), streamed.mustResolve()
	f.Fuzz(func(t *testing.T, data, cuts []byte) {
		if len(data) > 8<<10 {
			return
		}
		want, wantErr := readThrough(&piecesConn{data: data}, wholeCfg)
		got, gotErr := readThrough(&piecesConn{data: data, cuts: cuts}, streamedCfg)
		if !slices.Equal(got, want) {
			t.Fatalf("streamed across reads %v: %q\nwhole: %q", cuts, got, want)
		}
		if (gotErr == nil) != (wantErr == nil) || statusFor(gotErr) != statusFor(wantErr) {
			t.Fatalf("streamed across reads %v ended with %v, whole with %v", cuts, gotErr, wantErr)
		}
	})
}

// readThrough drains c's requests into strings, since every field borrows the
// read buffer: the head, written after the body was read, which must have left
// it alone, then the body and the trailers. A body that fails ends it with the
// body's error, and its request is not among those returned.
func readThrough(c net.Conn, cfg Config) ([]string, error) {
	var got []string
	var bodyErr error
	src := newRequestReader(c, nil, cfg)
	src.Stream()(func(b sluice.Batch[Request]) bool {
		for i := range b.Items {
			r := &b.Items[i]
			var body []byte
			if body, bodyErr = r.ReadAll(nil, math.MaxInt); bodyErr != nil {
				return false
			}
			got = append(got, fmt.Sprintf("%s %s %q %q %q", r.Method, r.Target, r.Headers, body, r.Trailers()))
		}
		return true
	})
	return got, errors.Join(bodyErr, src.Err())
}

// piecesConn delivers data in reads of the sizes cuts names, in turn and
// cycling, each at least one byte; with no cuts, all of it at once. Writes
// (an interim 100 Continue) are accepted and dropped.
type piecesConn struct {
	data []byte
	cuts []byte
	k    int
}

func (p *piecesConn) Read(b []byte) (int, error) {
	if len(p.data) == 0 {
		return 0, io.EOF
	}
	n := len(p.data)
	if len(p.cuts) > 0 {
		n = max(int(p.cuts[p.k%len(p.cuts)]), 1)
		p.k++
	}
	n = copy(b, p.data[:min(n, len(p.data))])
	p.data = p.data[n:]
	return n, nil
}

func (p *piecesConn) Write(b []byte) (int, error)      { return len(b), nil }
func (p *piecesConn) Close() error                     { return nil }
func (p *piecesConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (p *piecesConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (p *piecesConn) SetDeadline(time.Time) error      { return nil }
func (p *piecesConn) SetReadDeadline(time.Time) error  { return nil }
func (p *piecesConn) SetWriteDeadline(time.Time) error { return nil }
