package httpstream

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"

	"github.com/mlagarrigue/sluice"
	"github.com/mlagarrigue/sluice/internal/dgram"
	"github.com/mlagarrigue/sluice/net/quic"
)

// printedWays prints v by every verb and slog handler a program logs through.
func printedWays(v any) map[string]string {
	var text, js bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("up", "v", v)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("up", "v", v)
	outs := map[string]string{"slog text": text.String(), "slog json": js.String()}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%t"} {
		outs[verb] = fmt.Sprintf(verb, v) //nolint:govet // the verb is the subject
	}
	return outs
}

// A Server serving HTTP/3 holds each live *quic.Conn as a map key, and fmt
// dumps what a pointer inside a struct points to under %s: the Server then
// printed the fields of every connection, the reset tokens of the peer among
// them. The Request, served over the same connection, reached no secret
// through its fields, so its case is a defence and not a fix. The check is
// structural, so it needs no knowledge of the Conn: no output holds fmt's
// bad-verb dump of a pointer, and none names a Conn. An address is looked for
// in full: since Go 1.27 a Request's JSON holds the server's certificate
// (tls.ConnectionState.LocalCertificate), and "0x" turns up in its base64.
func TestServerPrintedHidesItsConnections(t *testing.T) {
	serverPC, clientPC := dgram.Pair()
	t.Cleanup(func() { _ = serverPC.Close(); _ = clientPC.Close() })
	ln, err := quic.NewListener(serverPC, h3ServerTLS(t), quic.DefaultConfig(), quic.ListenerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	var srv *Server
	got := make(chan map[string]map[string]string, 1)
	srv = &Server{Config: Config{Logger: discardLogger()}, Handler: func(_ context.Context, b sluice.Batch[Request]) sluice.Batch[Response] {
		got <- map[string]map[string]string{"Server": printedWays(srv), "Request": printedWays(b.Items[0])}
		return sluice.Batch[Response]{Items: []Response{{Status: 200}}}
	}}
	go func() { _ = srv.ServeQUIC(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	conn, err := quic.Dial(context.Background(), clientPC, serverPC.LocalAddr(), h3ClientTLS(), quic.DefaultConfig())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	s := askH3(t, conn, h3Request("GET", "/probe"))

	outs := <-got
	readH3Body(t, s)
	address := regexp.MustCompile(`0x[0-9a-f]{8,}`)
	for typ, ways := range outs {
		for way, out := range ways {
			if strings.Contains(out, "%!") || strings.Contains(out, "quic.Conn") || address.MatchString(out) {
				t.Errorf("%s printed by %s dumps its fields: %.160s", typ, way, out)
			}
		}
	}
}

// A nil *Request is given to slog as it is for any value: <nil> in text,
// null in JSON, not the report of a LogValue that panicked. A Request that is
// not nil reaches the text handler through its Format, which prints the
// request line, and the JSON handler marshals its exported fields as it
// always has.
func TestARequestPrintsNilAndRequestLine(t *testing.T) {
	var nilReq *Request
	var text, js bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("up", "v", nilReq)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("up", "v", nilReq)
	if strings.Contains(text.String(), "panic") || !strings.Contains(text.String(), "v=<nil>") {
		t.Errorf("nil *Request by slog text: %s", text.String())
	}
	if strings.Contains(js.String(), "panic") || !strings.Contains(js.String(), `"v":null`) {
		t.Errorf("nil *Request by slog json: %s", js.String())
	}
	if got := fmt.Sprintf("%v", nilReq); got != "<nil>" {
		t.Errorf("nil *Request by %%v = %q, want <nil>", got)
	}

	text.Reset()
	r := Request{Method: []byte("GET"), Target: []byte("/x")}
	slog.New(slog.NewTextHandler(&text, nil)).Info("up", "v", r)
	if want := "httpstream.Request{GET /x}"; !strings.Contains(text.String(), want) {
		t.Errorf("Request by slog text = %s, want it to hold %q", text.String(), want)
	}
}
