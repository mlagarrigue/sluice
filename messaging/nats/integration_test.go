package nats_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/messaging/nats"
)

func dial(tb testing.TB) *nats.Conn {
	tb.Helper()
	addr := os.Getenv("SLUICE_NATS")
	if addr == "" {
		tb.Skip("SLUICE_NATS is not set: no server to run against")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(tb.Context()), 10*time.Second)
	defer cancel()
	c, err := nats.Connect(ctx, nats.DialTCP(addr), nats.Config{Name: "sluice-test"})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = c.Close() })
	return c
}

// api calls the JetStream API and fails the test on an error it reports.
func api(t *testing.T, c *nats.Conn, subject string, body any) map[string]any {
	t.Helper()
	var b []byte // the API wants an empty payload where it takes none
	if body != nil {
		b, _ = json.Marshal(body)
	}
	m, err := c.Request(t.Context(), subject, b)
	if err != nil {
		t.Fatalf("%s: %v", subject, err)
	}
	var out map[string]any
	if err := json.Unmarshal(m.Data, &out); err != nil || out["error"] != nil {
		t.Fatalf("%s: %s", subject, m.Data)
	}
	return out
}

// jetstream creates a stream and an explicit-ack durable consumer of the
// test's own, holding n messages, and removes the stream afterwards.
func jetstream(t *testing.T, n int, ackWait time.Duration) (*nats.Conn, nats.ConsumerConfig) {
	t.Helper()
	c := dial(t)
	name := "T" + strings.ToUpper(rand.Text())
	api(t, c, "$JS.API.STREAM.CREATE."+name, map[string]any{"name": name, "subjects": []string{name + ".>"}})
	t.Cleanup(func() {
		admin := dial(t)
		_, _ = admin.Request(context.Background(), "$JS.API.STREAM.DELETE."+name, nil)
	})
	api(t, c, "$JS.API.CONSUMER.CREATE."+name+".work", map[string]any{
		"stream_name": name,
		"config":      map[string]any{"durable_name": "work", "ack_policy": "explicit", "ack_wait": ackWait.Nanoseconds()},
	})
	msgs := make([]nats.Outbound, n)
	for i := range msgs {
		msgs[i] = nats.Outbound{Subject: name + ".orders", Data: []byte(strconv.Itoa(i))}
	}
	if _, err := c.PublishAcked(t.Context(), msgs); err != nil {
		t.Fatal(err)
	}
	return c, nats.ConsumerConfig{Stream: name, Consumer: "work", BatchMessages: 1000, Expires: 200 * time.Millisecond}
}

func ackPending(t *testing.T, c *nats.Conn, cfg nats.ConsumerConfig) float64 {
	t.Helper()
	info := api(t, c, "$JS.API.CONSUMER.INFO."+cfg.Stream+"."+cfg.Consumer, nil)
	return info["num_ack_pending"].(float64)
}

// 2,500 messages in batches of 1,000; nothing acknowledged until Ack.
func TestConsumerReadsInBatchesAndAcknowledgesOnlyWhatItIsTold(t *testing.T) {
	c, cfg := jetstream(t, 2500, 30*time.Second)
	check := dial(t)
	k, err := c.Consume(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	src := k.Messages(ctx)
	var sizes []int
	seen := 0
	for b := range src.Stream() {
		sizes = append(sizes, len(b.Items))
		for i, m := range b.Items {
			if string(m.Data) != strconv.Itoa(seen+i) {
				t.Fatalf("message %d: %q", seen+i, m.Data)
			}
		}
		seen += len(b.Items)
		if p := ackPending(t, check, cfg); p != float64(len(b.Items)) {
			t.Fatalf("after %d delivered, %v unacknowledged; want this batch's %d", seen, p, len(b.Items))
		}
		for _, m := range b.Items {
			k.Ack(m.Reply)
		}
		if seen == 2500 {
			cancel()
		}
	}
	if err := src.Err(); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(sizes) != "[1000 1000 500]" {
		t.Fatalf("batches %v", sizes)
	}
	time.Sleep(100 * time.Millisecond) // the last acknowledgements, sent without a reply
	if p := ackPending(t, check, cfg); p != 0 {
		t.Fatalf("%v unacknowledged after every batch was", p)
	}
	if _, err := c.Request(t.Context(), "$JS.API.INFO", nil); err != nil {
		t.Fatalf("the connection after the stream stopped: %v", err)
	}
}

// A consumer that stops without acknowledging gets the messages again once
// AckWait has passed.
func TestConsumerRedeliversWhatWasNotAcknowledged(t *testing.T) {
	c, cfg := jetstream(t, 10, 300*time.Millisecond)
	cfg.BatchMessages = 10
	k, _ := c.Consume(cfg)
	var first []string
	for b := range k.Messages(t.Context()).Stream() {
		for _, m := range b.Items {
			first = append(first, string(m.Data))
		}
		k.Ack(b.Items[0].Reply) // one processed before the stop
		break
	}
	if len(first) != 10 {
		t.Fatalf("first read: %v", first)
	}
	time.Sleep(500 * time.Millisecond) // past AckWait
	k, _ = c.Consume(cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var again []string
	src := k.Messages(ctx)
	for b := range src.Stream() {
		for _, m := range b.Items {
			again = append(again, string(m.Data))
			k.Ack(m.Reply)
		}
		if len(again) >= 9 {
			cancel()
		}
	}
	if err := src.Err(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(again, ",") != "1,2,3,4,5,6,7,8,9" {
		t.Fatalf("redelivered %v, want the nine not acknowledged", again)
	}
}

func TestConsumerThatDoesNotExist(t *testing.T) {
	c, cfg := jetstream(t, 0, time.Second)
	cfg.Consumer = "absent"
	k, _ := c.Consume(cfg)
	_, err := k.Messages(t.Context()).Collect()
	var se *nats.StatusError
	if !errors.As(err, &se) {
		t.Fatalf("err %v, want a status", err)
	}
}

// stream creates a stream of the test's own on <name>.>, with extra settings
// merged in, and removes it afterwards.
func stream(t *testing.T, c *nats.Conn, extra map[string]any) string {
	t.Helper()
	name := "T" + strings.ToUpper(rand.Text())
	cfg := map[string]any{"name": name, "subjects": []string{name + ".>"}}
	for k, v := range extra {
		cfg[k] = v
	}
	api(t, c, "$JS.API.STREAM.CREATE."+name, cfg)
	t.Cleanup(func() {
		admin := dial(t)
		_, _ = admin.Request(context.Background(), "$JS.API.STREAM.DELETE."+name, nil)
	})
	return name
}

// 1,000 messages in one write, 1,000 acknowledgements in order.
func TestPublishAckedBatch(t *testing.T) {
	c := dial(t)
	name := stream(t, c, nil)
	msgs := make([]nats.Outbound, 1000)
	for i := range msgs {
		msgs[i] = nats.Outbound{Subject: name + ".orders", Data: []byte(strconv.Itoa(i))}
	}
	acks, err := c.PublishAcked(t.Context(), msgs)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range acks {
		if a.Err != nil || a.Stream != name || a.Sequence != uint64(i+1) {
			t.Fatalf("acknowledgement %d: %+v", i, a)
		}
	}
	if st, _ := api(t, c, "$JS.API.STREAM.INFO."+name, nil)["state"].(map[string]any); st["messages"] != float64(1000) {
		t.Fatalf("the stream holds %v", st["messages"])
	}
}

// A message no stream listens on, and one the stream refuses, each fail in
// their place; the others are stored, and the connection stays usable.
func TestPublishAckedErrorsInTheirPlace(t *testing.T) {
	c := dial(t)
	name := stream(t, c, map[string]any{"max_msgs": 2, "discard": "new"})
	acks, err := c.PublishAcked(t.Context(), []nats.Outbound{
		{Subject: name + ".a", Data: []byte("0")},
		{Subject: "nowhere." + name, Data: []byte("1")},
		{Subject: name + ".a", Data: []byte("2")},
		{Subject: name + ".a", Data: []byte("3")},
	})
	var se *nats.StatusError
	if !errors.As(err, &se) || se.Code != 503 || !strings.Contains(err.Error(), "2 of 4") {
		t.Fatalf("err %v, want message 1's 503 named, 2 of 4", err)
	}
	if len(acks) != 4 || acks[0].Sequence != 1 || acks[2].Sequence != 2 || !errors.As(acks[1].Err, &se) {
		t.Fatalf("acknowledgements %+v", acks)
	}
	var ae *nats.APIError
	if !errors.As(acks[3].Err, &ae) || ae.ErrCode != 10077 {
		t.Fatalf("past max_msgs with discard new: %+v", acks[3])
	}
	if _, err := c.Request(t.Context(), "$JS.API.INFO", nil); err != nil {
		t.Fatalf("the connection after: %v", err)
	}
}

// consumerOn creates a memory stream of the test's own and an explicit-ack
// durable consumer on it, with extra settings merged into the consumer's.
func consumerOn(t *testing.T, c *nats.Conn, extra map[string]any) (string, nats.ConsumerConfig) {
	t.Helper()
	name := stream(t, c, map[string]any{"storage": "memory"})
	cfg := map[string]any{"durable_name": "work", "ack_policy": "explicit"}
	for k, v := range extra {
		cfg[k] = v
	}
	api(t, c, "$JS.API.CONSUMER.CREATE."+name+".work", map[string]any{"stream_name": name, "config": cfg})
	return name, nats.ConsumerConfig{Stream: name, Consumer: "work", BatchMessages: 1000, Expires: 200 * time.Millisecond}
}

// readEvery reads the consumer until n messages arrived, and returns each
// message's number, written in its first bytes, with the batches' sizes.
func readEvery(t *testing.T, c *nats.Conn, cfg nats.ConsumerConfig, n int) (numbers []int, batches []int) {
	t.Helper()
	k, err := c.Consume(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	src := k.Messages(ctx)
	for b := range src.Stream() {
		batches = append(batches, len(b.Items))
		for _, m := range b.Items {
			if want := cfg.Stream + ".orders"; m.Subject != want {
				t.Fatalf("a message arrived on %q, want the stream's subject %q", m.Subject, want)
			}
			num, _, _ := strings.Cut(string(m.Data[:16]), " ")
			i, err := strconv.Atoi(num)
			if err != nil {
				t.Fatalf("message %q", m.Data[:16])
			}
			numbers = append(numbers, i)
			k.Ack(m.Reply)
		}
		if len(numbers) >= n {
			cancel()
		}
	}
	if err := src.Err(); err != nil {
		t.Fatal(err)
	}
	return numbers, batches
}

func publishNumbered(t *testing.T, c *nats.Conn, name string, n, size int) {
	t.Helper()
	for lo := 0; lo < n; lo += 8 {
		var msgs []nats.Outbound
		for i := lo; i < min(lo+8, n); i++ {
			data := make([]byte, size)
			copy(data, fmt.Sprintf("%-15d ", i))
			msgs = append(msgs, nats.Outbound{Subject: name + ".orders", Data: data})
		}
		if _, err := c.PublishAcked(t.Context(), msgs); err != nil {
			t.Fatal(err)
		}
	}
}

// A consumer that caps the bytes of a request (max_bytes) far under what a
// pull asks for refuses the first pull; the stream goes on without a bound,
// as it did before pulls carried one, and reads everything.
func TestConsumerCappingTheBytesOfARequestIsStillReadInFull(t *testing.T) {
	c := dial(t)
	name, cfg := consumerOn(t, c, map[string]any{"max_bytes": 1000})
	publishNumbered(t, c, name, 20, 100)
	numbers, _ := readEvery(t, c, cfg, 20)
	for i, n := range numbers {
		if n != i {
			t.Fatalf("message %d is number %d: %v", i, n, numbers)
		}
	}
	if len(numbers) != 20 {
		t.Fatalf("%d messages read, want 20", len(numbers))
	}
}

// Messages that together pass the bytes one pull may carry are read in
// several batches, none lost and none twice, the server cutting each pull
// where the next message would not fit.
func TestStreamBeyondOnePullsBytesIsReadInSeveralBatches(t *testing.T) {
	const count, size = 68, 1_000_000 // 68 MB, past the 64 MiB of a pull
	c := dial(t)
	name, cfg := consumerOn(t, c, nil)
	publishNumbered(t, c, name, count, size)
	numbers, batches := readEvery(t, c, cfg, count)
	seen := map[int]bool{}
	for _, n := range numbers {
		if seen[n] || n < 0 || n >= count {
			t.Fatalf("message %d lost or twice in %v", n, numbers)
		}
		seen[n] = true
	}
	if len(numbers) != count || len(batches) < 2 {
		t.Fatalf("%d messages in batches %v, want %d in at least two", len(numbers), batches, count)
	}
}

func numWaiting(t *testing.T, c *nats.Conn, cfg nats.ConsumerConfig) float64 {
	t.Helper()
	return api(t, c, "$JS.API.CONSUMER.INFO."+cfg.Stream+"."+cfg.Consumer, nil)["num_waiting"].(float64)
}

// One message per pull, thousands of pulls: each pull the batch fills leaves
// nothing open at the server, and the server's own end-of-pull status for it
// ("409 Batch Completed") is not taken for the next pull's answer. Read as it
// once was, those statuses handed over empty batches and opened a pull for each,
// until the server refused with "Exceeded MaxWaiting" and the stream ended.
func TestThousandsOfFullPullsAreReadInFullAndLeaveNoneOpen(t *testing.T) {
	const count = 3000
	c := dial(t)
	name, cfg := consumerOn(t, c, nil)
	cfg.BatchMessages, cfg.Expires = 1, 10*time.Second
	publishNumbered(t, c, name, count, 16)
	numbers, _ := readEvery(t, c, cfg, count)
	for i, n := range numbers {
		if n != i {
			t.Fatalf("message %d is number %d", i, n)
		}
	}
	if len(numbers) != count {
		t.Fatalf("%d messages read, want %d", len(numbers), count)
	}
	if w := numWaiting(t, c, cfg); w != 0 {
		t.Fatalf("%v pulls still open at the server after the stream stopped", w)
	}
}

// With max_deliver 1 a message handed to no one is lost for good: a stream
// stopped in the middle and another begun on the same consumer see every
// message exactly once.
func TestAStoppedStreamLeavesNoMessageToNoOne(t *testing.T) {
	const count, stopAt = 300, 100
	c := dial(t)
	name, cfg := consumerOn(t, c, map[string]any{"max_deliver": 1})
	cfg.BatchMessages, cfg.Expires = 1, 10*time.Second
	publishNumbered(t, c, name, count, 16)
	first, _ := readEvery(t, c, cfg, stopAt)
	second, _ := readEvery(t, c, cfg, count-len(first))
	seen := map[int]int{}
	for _, n := range append(first, second...) {
		seen[n]++
	}
	for i := range count {
		if seen[i] != 1 {
			t.Fatalf("message %d seen %d times across the two streams (%d and %d messages)", i, seen[i], len(first), len(second))
		}
	}
}

// nats-server answers a message it refuses with one -ERR, in order and before
// the PONG of the PING that follows, which is what puts each refusal in its
// message's place. "$NRG." is reserved to the server: it refuses the subject to
// every client, without a configuration of permissions.
func TestAMessageTheServerRefusesKeepsTheRestOfTheBatch(t *testing.T) {
	c, cfg := jetstream(t, 0, 30*time.Second)
	stored := nats.Outbound{Subject: cfg.Stream + ".orders", Data: []byte("x")}
	refused := nats.Outbound{Subject: "$NRG.refused", Data: []byte("x")}
	for range 2 { // the second finds the connection in step
		acks, err := c.PublishAcked(t.Context(), []nats.Outbound{refused, stored, refused, stored, {Subject: "no.stream.listens"}})
		if err == nil || len(acks) != 5 {
			t.Fatalf("PublishAcked = %+v, %v; want 5 outcomes and an error", acks, err)
		}
		var e *nats.Error
		var s *nats.StatusError
		if !errors.As(acks[0].Err, &e) || !errors.As(acks[2].Err, &e) || acks[1].Err != nil || acks[3].Err != nil || !errors.As(acks[4].Err, &s) {
			t.Errorf("outcomes %+v; want refused, stored, refused, stored, 503", acks)
		}
	}
	var e *nats.Error
	if _, err := c.Request(t.Context(), "$NRG.refused", nil); !errors.As(err, &e) || errors.Is(err, nats.ErrConnBroken) {
		t.Errorf("Request on a refused subject: %v, want an *Error on a live connection", err)
	}
	if _, err := c.Request(t.Context(), "$JS.API.INFO", nil); err != nil {
		t.Errorf("the connection after the refusals: %v", err)
	}
}
