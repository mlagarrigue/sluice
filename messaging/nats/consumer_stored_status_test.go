package nats

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// storedStatusLooking serves one stored message, on the stream's own subject,
// whose header reads like a status, then ends the pull with a 408 on the
// pull's reply subject. It returns how many messages the consumer delivered.
func storedStatusLooking(t *testing.T, payload string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte(`INFO {"headers":true,"max_payload":1048576}` + "\r\n"))
		br := bufio.NewReader(conn)
		sids := map[string]string{} // inbox -> sid
		pulls := 0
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
				if _, err := br.Discard(n + 2); err != nil {
					return
				}
				if !strings.HasPrefix(f[1], "$JS.API.CONSUMER.MSG.NEXT.") || len(f) != 4 {
					continue
				}
				pulls++
				reply := f[2]
				sid := sids[reply[:strings.LastIndexByte(reply, '.')]]
				var out string
				if pulls == 1 {
					hdr := "NATS/1.0 404 x\r\n\r\n"
					out += fmt.Sprintf("HMSG orders.1 %s $JS.ACK.S.C.1.1.1.1.1 %d %d\r\n%s%s\r\n", sid, len(hdr), len(hdr)+len(payload), hdr, payload)
				}
				end := "NATS/1.0 408 Request Timeout\r\n\r\n"
				out += fmt.Sprintf("HMSG %s %s %d %d\r\n%s\r\n", reply, sid, len(end), len(end), end)
				if _, err := conn.Write([]byte(out)); err != nil {
					return
				}
			}
		}
	}()
	c, err := Connect(t.Context(), DialTCP(ln.Addr().String()), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	k, err := c.Consume(ConsumerConfig{Stream: "S", Consumer: "C", BatchMessages: 2})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	got := 0
	for b := range k.Messages(ctx).Stream() {
		got += len(b.Items)
		if got > 0 {
			break
		}
	}
	return got
}

// A status is what arrives on the pulls' reply subjects. A stored message is
// delivered whatever its header says, with data or without.
func TestAStoredMessageWithAStatusLookingHeaderIsDelivered(t *testing.T) {
	if got := storedStatusLooking(t, "x"); got != 1 {
		t.Fatalf("control: a stored message with data delivered %d, want 1", got)
	}
	if got := storedStatusLooking(t, ""); got != 1 {
		t.Errorf("a stored message with a status-looking header and no data: %d delivered, want 1", got)
	}
}
