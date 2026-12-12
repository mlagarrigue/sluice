package nats

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// pullRequest is the part of a pull request these tests read.
type pullRequest struct {
	Batch    int  `json:"batch"`
	MaxBytes *int `json:"max_bytes"`
}

// reply is what the fake server sends back for one pull: a status line when
// status is set (a header and no payload), a message on subject otherwise.
type reply struct {
	status string
	data   []byte
	// forPull, when set, addresses a status to that earlier pull's reply
	// subject instead of the current one's: what a server sends late.
	forPull int
}

const replySubject = "$JS.ACK.S.C.1.1.1.1.1"

// scriptedJetStream answers the n-th pull on $JS.API.CONSUMER.MSG.NEXT with
// what script returns for it, and records every request it received.
func scriptedJetStream(t *testing.T, script func(n int, req pullRequest) []reply) (DialFunc, func() []pullRequest) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var reqs []pullRequest
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte(`INFO {"headers":true,"max_payload":1048576}` + "\r\n"))
		br := bufio.NewReader(conn)
		sids := map[string]string{} // inbox -> sid
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			switch strings.ToUpper(f[0]) {
			case "PING":
				_, _ = conn.Write([]byte("PONG\r\n"))
			case "SUB":
				sids[strings.TrimSuffix(f[1], ".*")] = f[2]
			case "PUB":
				n, _ := strconv.Atoi(f[len(f)-1])
				body := make([]byte, n+2)
				if _, err := io.ReadFull(br, body); err != nil {
					return
				}
				if !strings.HasPrefix(f[1], "$JS.API.CONSUMER.MSG.NEXT.") || len(f) != 4 {
					continue
				}
				var req pullRequest
				if err := json.Unmarshal(body[:n], &req); err != nil {
					t.Errorf("pull request %q: %v", body[:n], err)
					return
				}
				mu.Lock()
				reqs = append(reqs, req)
				count := len(reqs)
				mu.Unlock()
				// A pull's reply subject is its subscription's inbox and a
				// number; the status goes to it, the messages carry the
				// stream's subject.
				sid, ok := sids[f[2]]
				prefix := f[2][:strings.LastIndexByte(f[2], '.')]
				if !ok {
					sid = sids[prefix]
				}
				for _, r := range script(count, req) {
					var out []byte
					if r.status != "" {
						hdr := "NATS/1.0 " + r.status + "\r\n\r\n"
						to := f[2]
						if r.forPull > 0 {
							to = prefix + "." + strconv.Itoa(r.forPull)
						}
						out = fmt.Appendf(nil, "HMSG %s %s %d %d\r\n%s\r\n", to, sid, len(hdr), len(hdr), hdr)
					} else {
						out = fmt.Appendf(nil, "MSG s.orders %s %s %d\r\n", sid, replySubject, len(r.data))
						out = append(out, r.data...)
						out = append(out, "\r\n"...)
					}
					if _, err := conn.Write(out); err != nil {
						return
					}
				}
			}
		}
	}()
	return DialTCP(ln.Addr().String()), func() []pullRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]pullRequest(nil), reqs...)
	}
}

var (
	statusDeleted = reply{status: "409 Consumer Deleted"}
	statusMaxByte = reply{status: "409 Message Size Exceeds MaxBytes"}
)

func refusedMaxBytes(of string) reply {
	return reply{status: "409 Exceeded MaxRequestMaxBytes of " + of}
}

// readAll runs one Messages call to its end and returns the sizes of the
// batches it yielded, in messages, and the error it ended with.
func readAll(t *testing.T, k *Consumer) ([]int, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	src := k.Messages(ctx)
	var sizes []int
	for b := range src.Stream() {
		sizes = append(sizes, len(b.Items))
	}
	return sizes, src.Err()
}

func consumerOn(t *testing.T, dial DialFunc, cfg Config) *Consumer {
	t.Helper()
	return consumerBatching(t, dial, cfg, 100)
}

func consumerBatching(t *testing.T, dial DialFunc, cfg Config, batch int) *Consumer {
	t.Helper()
	c, err := Connect(t.Context(), dial, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	k, err := c.Consume(ConsumerConfig{Stream: "S", Consumer: "C", BatchMessages: batch})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func maxBytesOf(r pullRequest) string {
	if r.MaxBytes == nil {
		return "none"
	}
	return strconv.Itoa(*r.MaxBytes)
}

// Every pull names the bytes its batch may hold: the larger of 64 MiB and one
// message this connection accepts, plus the 64 KiB a subject and a reply
// subject take.
func TestEveryPullBoundsItsBatchInBytes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload int
		want    string
	}{
		{"default", 0, strconv.Itoa(64 << 20)},
		{"a larger message bound", 100 << 20, strconv.Itoa(100<<20 + 64<<10)},
		{"a message bound near the largest int", math.MaxInt - 10, strconv.Itoa(math.MaxInt)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial, reqs := scriptedJetStream(t, func(int, pullRequest) []reply { return []reply{statusDeleted} })
			k := consumerOn(t, dial, Config{MaxPayloadBytes: tc.payload})
			_, _ = readAll(t, k)
			got := reqs()
			if len(got) != 1 || maxBytesOf(got[0]) != tc.want {
				t.Fatalf("pull requests carry max_bytes %v, want one with %s", got, tc.want)
			}
		})
	}
}

// A batch that already holds messages when the next one does not fit is a
// pull that ended: the batch is handed over and the next pull asks again.
func TestAPartialBatchEndsNormallyAtTheByteBound(t *testing.T) {
	dial, reqs := scriptedJetStream(t, func(n int, _ pullRequest) []reply {
		if n == 1 {
			return []reply{{data: []byte("a")}, {data: []byte("b")}, statusMaxByte}
		}
		return []reply{statusDeleted}
	})
	k := consumerOn(t, dial, Config{})
	sizes, err := readAll(t, k)
	var se *StatusError
	if fmt.Sprint(sizes) != "[2]" || len(reqs()) != 2 || !errors.As(err, &se) || !strings.Contains(se.Description, "Deleted") {
		t.Fatalf("batches %v, %d pulls, err %v; want [2], 2 pulls, ended by the second pull's 409 Consumer Deleted", sizes, len(reqs()), err)
	}
}

// With nothing in the batch, the message is past what this client accepts and
// every next pull would draw the same refusal: the stream ends, the
// connection stays usable.
func TestAMessageBeyondTheByteBoundEndsTheStreamWithErrTooLarge(t *testing.T) {
	dial, reqs := scriptedJetStream(t, func(int, pullRequest) []reply { return []reply{statusMaxByte} })
	k := consumerOn(t, dial, Config{})
	sizes, err := readAll(t, k)
	var se *StatusError
	if len(sizes) != 0 || len(reqs()) != 1 || !errors.Is(err, ErrTooLarge) || !errors.As(err, &se) || se.Code != 409 {
		t.Fatalf("batches %v, %d pulls, err %v; want none, 1 pull, ErrTooLarge and a *StatusError 409", sizes, len(reqs()), err)
	}
	// The connection is kept: the same consumer reads again, and draws the
	// same refusal.
	if _, err := readAll(t, k); !errors.Is(err, ErrTooLarge) || len(reqs()) != 2 {
		t.Fatalf("a second stream: %d pulls in all, err %v; want 2 and ErrTooLarge again", len(reqs()), err)
	}
}

// A consumer that caps the bytes of a request below what this client asks
// still works: once per stream the pulls ask for what it allows, or for no
// bound when that is below one message this client accepts.
func TestAConsumerCappingMaxBytesStillServes(t *testing.T) {
	for _, tc := range []struct {
		name, limit, want string
		payload           int
	}{
		{"a large cap", strconv.Itoa(50 << 20), strconv.Itoa(50 << 20), 1 << 20},
		{"a small cap", "1000", "none", 1 << 20},
		{"an unreadable cap", "many", "none", 1 << 20},
		{"a cap under a message bound near the largest int", strconv.Itoa(50 << 20), "none", math.MaxInt - 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial, reqs := scriptedJetStream(t, func(n int, _ pullRequest) []reply {
				switch n {
				case 1:
					return []reply{refusedMaxBytes(tc.limit)}
				case 2:
					return []reply{{data: []byte("a")}, {status: "408 Request Timeout"}}
				}
				return []reply{statusDeleted}
			})
			k := consumerOn(t, dial, Config{MaxPayloadBytes: tc.payload})
			sizes, err := readAll(t, k)
			var se *StatusError
			if fmt.Sprint(sizes) != "[1]" || !errors.As(err, &se) || !strings.Contains(se.Description, "Deleted") {
				t.Fatalf("batches %v, err %v; want [1] and the 409 Consumer Deleted that ends it", sizes, err)
			}
			got := reqs()
			if len(got) != 3 || maxBytesOf(got[0]) == "none" || maxBytesOf(got[1]) != tc.want || maxBytesOf(got[2]) != tc.want {
				t.Fatalf("max_bytes of the pulls %v, want a bound, then %s twice", got, tc.want)
			}
		})
	}
}

// The fallback is taken once: a second refusal ends the stream.
func TestASecondMaxBytesRefusalEndsTheStream(t *testing.T) {
	for _, limit := range []string{strconv.Itoa(50 << 20), "1000"} {
		dial, reqs := scriptedJetStream(t, func(int, pullRequest) []reply { return []reply{refusedMaxBytes(limit)} })
		k := consumerOn(t, dial, Config{MaxPayloadBytes: 1 << 20})
		_, err := readAll(t, k)
		var se *StatusError
		if len(reqs()) != 2 || !errors.As(err, &se) || se.Code != 409 {
			t.Errorf("cap %s: %d pulls, err %v; want 2 pulls and a *StatusError 409", limit, len(reqs()), err)
		}
	}
}

// What one stream learned about the consumer is its own: the next call of
// Messages on the same Consumer starts from the full bound again.
func TestTheMaxBytesFallbackBelongsToOneStream(t *testing.T) {
	dial, reqs := scriptedJetStream(t, func(n int, _ pullRequest) []reply {
		if n == 1 {
			return []reply{refusedMaxBytes("1000")}
		}
		return []reply{statusDeleted}
	})
	k := consumerOn(t, dial, Config{MaxPayloadBytes: 1 << 20})
	_, _ = readAll(t, k)
	_, _ = readAll(t, k)
	got := reqs()
	if len(got) != 3 || maxBytesOf(got[0]) != strconv.Itoa(64<<20) || maxBytesOf(got[1]) != "none" || maxBytesOf(got[2]) != strconv.Itoa(64<<20) {
		t.Fatalf("max_bytes of the pulls %v, want %d, none, %d", got, 64<<20, 64<<20)
	}
}

// A batch that uses the bound to the byte is complete: the server delivers
// the last message and sends nothing more for that pull, so a client that
// waited for a status would stand until its read timed out. The size of a
// message is the server's: subject, reply subject, headers and payload.
func TestABatchThatFillsTheByteBoundExactlyIsHandedOver(t *testing.T) {
	const each = 8 << 20
	data := make([]byte, each-len("s.orders")-len(replySubject))
	dial, _ := scriptedJetStream(t, func(n int, _ pullRequest) []reply {
		if n > 1 {
			return []reply{statusDeleted}
		}
		out := make([]reply, 64<<20/each)
		for i := range out {
			out[i] = reply{data: data}
		}
		return out
	})
	k := consumerOn(t, dial, Config{})
	start := time.Now()
	sizes, err := readAll(t, k)
	var se *StatusError
	if fmt.Sprint(sizes) != "[8]" || !errors.As(err, &se) || !strings.Contains(se.Description, "Deleted") {
		t.Fatalf("batches %v, err %v after %v; want [8] and the next pull's 409 Consumer Deleted", sizes, err, time.Since(start))
	}
}

// A pull whose batch the count fills is followed by "409 Batch Completed"
// when bytes are left, which the server addresses to that pull's own reply
// subject: the client has left by then, and the status must not be taken for
// the next pull's answer, which would hand over an empty batch and leave a
// pull open at the server for every one of them.
func TestAStatusEndingAnEarlierPullIsNotTheNextPullsAnswer(t *testing.T) {
	dial, reqs := scriptedJetStream(t, func(n int, _ pullRequest) []reply {
		if n > 3 {
			return []reply{statusDeleted}
		}
		return []reply{{data: []byte("a")}, {data: []byte("b")}, {status: "409 Batch Completed"}}
	})
	k := consumerBatching(t, dial, Config{}, 2)
	sizes, err := readAll(t, k)
	var se *StatusError
	if fmt.Sprint(sizes) != "[2 2 2]" || len(reqs()) != 4 || !errors.As(err, &se) || !strings.Contains(se.Description, "Deleted") {
		t.Fatalf("batches %v, %d pulls, err %v; want [2 2 2], 4 pulls, ended by the last pull's 409 Consumer Deleted", sizes, len(reqs()), err)
	}
}

// The refusal of a message too large for a pull that was already handed over
// is no refusal of the next pull, whose batch is still empty.
func TestALateMaxBytesRefusalOfAnEarlierPullDoesNotEndTheStream(t *testing.T) {
	dial, _ := scriptedJetStream(t, func(n int, _ pullRequest) []reply {
		switch n {
		case 1:
			return []reply{{data: []byte("a")}, {data: []byte("b")}, {status: statusMaxByte.status, forPull: 1}}
		case 2:
			return []reply{{data: []byte("c")}, {data: []byte("d")}}
		}
		return []reply{statusDeleted}
	})
	k := consumerBatching(t, dial, Config{}, 2)
	sizes, err := readAll(t, k)
	var se *StatusError
	if fmt.Sprint(sizes) != "[2 2]" || !errors.As(err, &se) || errors.Is(err, ErrTooLarge) {
		t.Fatalf("batches %v, err %v; want [2 2] and the 409 Consumer Deleted that ends it", sizes, err)
	}
}

// A MaxPayloadBytes near the largest int must not wrap the sum that sizes a
// pull: the pull asks for what the connection accepts, as it did when pulls
// carried no bound.
func TestAMaxPayloadNearTheLargestIntDoesNotWrapThePullBound(t *testing.T) {
	c := &Conn{r: reader{maxPayload: math.MaxInt - 10}}
	k := &Consumer{c: c}
	if got := k.pullMaxBytes(); got != math.MaxInt {
		t.Errorf("pullMaxBytes = %d, want %d", got, math.MaxInt)
	}
	st := &pullState{maxBytes: k.pullMaxBytes()}
	if k.refusedMaxBytes(st, "409 Exceeded MaxRequestMaxBytes of 1000") && st.maxBytes != 0 {
		t.Errorf("a cap of 1000 under a message of %d bytes was taken: maxBytes %d", math.MaxInt-10, st.maxBytes)
	}
}
