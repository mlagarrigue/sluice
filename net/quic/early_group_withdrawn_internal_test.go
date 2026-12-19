package quic

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// earlyTicketFromADial runs a listener on serverCfg that admits 0-RTT and a
// first Dial under curves, so that the client's cache holds a 0-RTT ticket
// naming the group that connection negotiated, which it returns.
func earlyTicketFromADial(t *testing.T, serverCfg *tls.Config, curves []tls.CurveID) (net.Addr, *tls.Config, *ticketLanded, func() net.PacketConn, tls.CurveID) {
	t.Helper()
	serverPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(serverPC, serverCfg, DefaultConfig(), ListenerConfig{EarlyData: true})
	if err != nil {
		_ = serverPC.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go echoEachStream(l)
	cache := &ticketLanded{ClientSessionCache: tls.NewLRUClientSessionCache(2), stored: make(chan struct{}, 1)}
	cfg := ClientTLSForTest()
	cfg.ClientSessionCache = cache
	cfg.CurvePreferences = curves
	listen := func() net.PacketConn {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	first, err := Dial(ctx, listen(), l.Addr(), cfg, DefaultConfig())
	if err != nil {
		t.Fatalf("first handshake: %v", err)
	}
	group := first.ConnectionState().CurveID
	select {
	case <-cache.stored:
	case <-ctx.Done():
		t.Fatal("no session ticket reached the client")
	}
	_ = first.Close()
	return l.Addr(), cfg, cache, listen, group
}

// dialEarlyToTheEnd runs DialEarly and waits for its handshake to complete.
func dialEarlyToTheEnd(t *testing.T, pc net.PacketConn, addr net.Addr, cfg *tls.Config) *Conn {
	t.Helper()
	c, err := dialEarlyOutcome(t, pc, addr, cfg)
	if err != nil {
		t.Fatalf("DialEarly: %v", err)
	}
	return c
}

// dialEarlyOutcome runs DialEarly and returns the connection once its
// handshake completes, or what ended it: DialEarly's error, or the
// connection's when it returned early and the handshake failed after.
func dialEarlyOutcome(t *testing.T, pc net.PacketConn, addr net.Addr, cfg *tls.Config) (*Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := DialEarly(ctx, pc, addr, cfg, DefaultConfig())
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = c.Close() })
	select {
	case <-c.HandshakeComplete():
		return c, nil
	case <-c.Done():
		return nil, fmt.Errorf("the DialEarly connection ended: %w", c.Err())
	case <-ctx.Done():
		t.Fatal("the handshake did not complete")
		return nil, nil
	}
}

// awaitTicketNaming waits until cache holds, under key, a ticket naming
// group. A landing is not enough: DialEarly puts back the ticket it looked
// at (earlyTLSConfig), and that Put signals too.
func awaitTicketNaming(t *testing.T, cache *ticketLanded, key string, group tls.CurveID) {
	t.Helper()
	timeout := time.After(20 * time.Second)
	for {
		if cs, ok := cache.Get(key); ok && cs != nil {
			if _, state, err := cs.ResumptionState(); err == nil && state != nil {
				if got, ok := rememberedGroup(state.Extra); ok && got == group {
					return
				}
			}
		}
		select {
		case <-cache.stored:
		case <-timeout:
			t.Fatalf("no ticket naming %v reached the client", group)
		}
	}
}

func (c *Conn) offeredEarly() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.earlyOffered
}

// checkDialEarlyResumesAsDial dials early twice on a cache whose ticket names
// a group crypto/tls no longer offers. The first DialEarly resumes the ticket
// as Dial would, without 0-RTT; the ticket that connection leaves names a
// group still offered, and the next DialEarly sends 0-RTT under it.
func checkDialEarlyResumesAsDial(t *testing.T, addr net.Addr, cfg *tls.Config, cache *ticketLanded, listen func() net.PacketConn) {
	t.Helper()
	c := dialEarlyToTheEnd(t, listen(), addr, cfg)
	state := c.ConnectionState()
	if !state.DidResume {
		t.Error("the ticket was not resumed")
	}
	if c.offeredEarly() {
		t.Error("0-RTT was offered without the group the ticket names")
	}
	awaitTicketNaming(t, cache, cfg.ServerName, state.CurveID)
	_ = c.Close()

	next := dialEarlyToTheEnd(t, listen(), addr, cfg)
	if !next.offeredEarly() {
		t.Error("the next DialEarly offered no 0-RTT")
	}
	if got := next.ConnectionState().CurveID; got != state.CurveID {
		t.Errorf("the next DialEarly negotiated %v, want %v, the group its ticket names", got, state.CurveID)
	}
}

// offeredGroups reads the groups crypto/tls offers: the caller's when it
// names some crypto/tls implements, its defaults otherwise, under the
// GODEBUG of the moment.
func TestOfferedGroupsAreTheClientHellos(t *testing.T) {
	if got := offeredGroups([]tls.CurveID{tls.CurveP256}); !slices.Equal(got, []tls.CurveID{tls.CurveP256}) {
		t.Errorf("P-256 named alone: offered %v", got)
	}
	if got := offeredGroups(nil); !slices.Contains(got, tls.X25519) || !slices.Contains(got, tls.X25519MLKEM768) {
		t.Errorf("the default groups: offered %v, want X25519 and X25519MLKEM768 among them", got)
	}
	withoutMLKEM(t)
	if got := offeredGroups(nil); !slices.Contains(got, tls.X25519) || slices.Contains(got, tls.X25519MLKEM768) {
		t.Errorf("the default groups under tlsmlkem=0: offered %v, want X25519 without X25519MLKEM768", got)
	}
}

// withoutMLKEM takes ML-KEM out of crypto/tls's default groups for the rest
// of the test.
func withoutMLKEM(t *testing.T) {
	t.Helper()
	godebug := "tlsmlkem=0"
	if prev := os.Getenv("GODEBUG"); prev != "" {
		godebug = prev + "," + godebug
	}
	t.Setenv("GODEBUG", godebug)
}

// A ticket naming X25519MLKEM768, as two Go ends choose by default, read
// back once GODEBUG=tlsmlkem=0 took ML-KEM out of crypto/tls's defaults.
// DialEarly narrowed the client's groups to the ticket's: with Go 1.26,
// whose crypto/tls keeps only the groups its defaults hold, that left a
// ClientHello with no group at all, and every DialEarly failed ("no
// supported elliptic curves") until the ticket expired; with Go 1.27, which
// applies tlsmlkem to the defaults alone, the copy offered the group the
// setting withdrew. Both are the same mistake — the copy offered a group
// crypto/tls would not offer for the caller's Config — and DialEarly now
// resumes as Dial does.
func TestDialEarlyResumesAsDialWhenTheTicketsGroupIsNoLongerOffered(t *testing.T) {
	addr, cfg, cache, listen, group := earlyTicketFromADial(t, ServerTLSForTest(t), nil)
	if group != tls.X25519MLKEM768 {
		t.Fatalf("the first handshake negotiated %v, want X25519MLKEM768", group)
	}
	withoutMLKEM(t)
	checkDialEarlyResumesAsDial(t, addr, cfg, cache, listen)
}

// A client that names X25519MLKEM768 among its groups, under the same
// GODEBUG. Whether crypto/tls still offers it then depends on the release
// (Go 1.26 keeps only what its defaults hold, Go 1.27 keeps what the caller
// names), and DialEarly follows crypto/tls: it narrows to the group where
// crypto/tls offers it and resumes as Dial where it does not. The server
// names the same groups, so that it takes what either release offers, and
// both DialEarly calls complete, as Dial would.
func TestDialEarlyCompletesWhenTheCallerNamesTheTicketsGroup(t *testing.T) {
	curves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	serverCfg := ServerTLSForTest(t)
	serverCfg.CurvePreferences = curves
	addr, cfg, cache, listen, group := earlyTicketFromADial(t, serverCfg, curves)
	if group != tls.X25519MLKEM768 {
		t.Fatalf("the first handshake negotiated %v, want X25519MLKEM768", group)
	}
	withoutMLKEM(t)
	c := dialEarlyToTheEnd(t, listen(), addr, cfg)
	awaitTicketNaming(t, cache, cfg.ServerName, c.ConnectionState().CurveID)
	_ = c.Close()
	dialEarlyToTheEnd(t, listen(), addr, cfg)
}

// A server that no longer takes the group a ticket names refuses the
// ClientHello DialEarly narrowed to it with handshake_failure, which the
// client cannot foresee: that connection is lost, as one a
// HelloRetryRequest meets. The ticket goes with it — the cache hands each
// ticket out once, and crypto/tls drops a ticket whose resumption failed —
// so the next DialEarly is a full handshake and completes, as Dial would;
// a ticket kept would fail every DialEarly until it expired.
func TestDialEarlyRecoversFromAServerThatDroppedTheTicketsGroup(t *testing.T) {
	addr, cfg, listen := aServerThatDroppedTheTicketsGroup(t)
	if _, err := dialEarlyOutcome(t, listen(), addr, cfg); err == nil {
		t.Fatal("the first DialEarly completed: the server took the narrowed ClientHello, the test proves nothing")
	}
	c := dialEarlyToTheEnd(t, listen(), addr, cfg)
	if c.ConnectionState().DidResume {
		t.Error("the next DialEarly resumed: the refused ticket was offered again")
	}
}

// aServerThatDroppedTheTicketsGroup leaves a 0-RTT ticket naming
// X25519MLKEM768 in the client's cache, then has the server take X25519 and
// P-256 alone.
func aServerThatDroppedTheTicketsGroup(t *testing.T) (net.Addr, *tls.Config, func() net.PacketConn) {
	t.Helper()
	serverCfg := ServerTLSForTest(t)
	var dropped atomic.Bool
	serverCfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if !dropped.Load() {
			return nil, nil
		}
		own := serverCfg.Clone()
		own.GetConfigForClient = nil
		own.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		return own, nil
	}
	addr, cfg, _, listen, group := earlyTicketFromADial(t, serverCfg, nil)
	if group != tls.X25519MLKEM768 {
		t.Fatalf("the first handshake negotiated %v, want X25519MLKEM768", group)
	}
	dropped.Store(true)
	return addr, cfg, listen
}

// The handshake_failure that ends a 0-RTT resumption narrowed to the
// ticket's group says what happened and what to do, as a HelloRetryRequest
// does: it wraps ErrEarlyDataRejected and errEarlyGroupRefused over the
// server's ConnectionError. The same alert on a handshake that offered no
// narrowed 0-RTT — a Dial whose only group the server refuses — stays the
// server's ConnectionError alone.
func TestDialEarlyNamesTheRefusalOfTheTicketsGroup(t *testing.T) {
	addr, cfg, listen := aServerThatDroppedTheTicketsGroup(t)
	_, err := dialEarlyOutcome(t, listen(), addr, cfg)
	ce, ok := errors.AsType[*ConnectionError](err)
	if !ok || ce.Code != transportCryptoErrorBase+alertHandshakeFailure {
		t.Fatalf("the first DialEarly ended with %v; want the server's handshake_failure (0x128), the test proves nothing", err)
	}
	if !errors.Is(err, ErrEarlyDataRejected) || !errors.Is(err, errEarlyGroupRefused) {
		t.Errorf("the first DialEarly ended with %v; want ErrEarlyDataRejected saying the ticket's group was refused, over the server's ConnectionError", err)
	}

	only := cfg.Clone()
	only.ClientSessionCache = nil
	only.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := Dial(ctx, listen(), addr, only, DefaultConfig())
	if err == nil {
		_ = c.Close()
		t.Fatal("Dial offering X25519MLKEM768 alone completed: the server took it, the control proves nothing")
	}
	if ce, ok := errors.AsType[*ConnectionError](err); !ok || ce.Code != transportCryptoErrorBase+alertHandshakeFailure {
		t.Fatalf("Dial ended with %v; want the server's handshake_failure (0x128)", err)
	}
	if errors.Is(err, ErrEarlyDataRejected) || errors.Is(err, errEarlyGroupRefused) {
		t.Errorf("Dial ended with %v: a handshake_failure outside a narrowed 0-RTT resumption was renamed", err)
	}
}

// The same under FIPS 140-3 mode, which keeps X25519 out of crypto/tls's
// groups: a ticket stored before the process ran with fips140=on names it.
// GODEBUG's fips140 is read at start-up, so the test runs itself again in a
// child process with the mode on; there the first handshake cannot choose
// X25519, so the ticket's group entry is rewritten to it, as a cache kept
// from before the switch holds it.
func TestDialEarlyResumesAsDialWhenFIPSModeLeavesTheTicketsGroupOut(t *testing.T) {
	if os.Getenv("SLUICE_EARLY_FIPS_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDialEarlyResumesAsDialWhenFIPSModeLeavesTheTicketsGroupOut$", "-test.v") //nolint:gosec // G204: the test binary itself
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=on", "SLUICE_EARLY_FIPS_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the child under fips140=on failed: %v\n%s", err, out)
		}
		return
	}
	if !fips140.Enabled() {
		t.Fatal("the child runs without fips140=on")
	}
	addr, cfg, cache, listen, _ := earlyTicketFromADial(t, ServerTLSForTest(t), nil)
	inner := cache.ClientSessionCache
	cs, ok := inner.Get(cfg.ServerName)
	if !ok || cs == nil {
		t.Fatal("no ticket in the cache")
	}
	ticket, state, err := cs.ResumptionState()
	if err != nil || state == nil || !state.EarlyData {
		t.Fatalf("the ticket allows no 0-RTT: %v", err)
	}
	state.Extra = slices.DeleteFunc(state.Extra, func(e []byte) bool { return bytes.HasPrefix(e, groupMagic) })
	state.Extra = append(state.Extra, groupEntry(tls.X25519))
	if cs, err = tls.NewResumptionState(ticket, state); err != nil {
		t.Fatal(err)
	}
	inner.Put(cfg.ServerName, cs)
	checkDialEarlyResumesAsDial(t, addr, cfg, cache, listen)
}

// A DialEarly whose CurvePreferences leave the ticket's group out offers
// its own groups with 0-RTT, unnarrowed (earlyTLSConfig). A server that
// takes none of them refuses it with handshake_failure, which is then the
// server's ConnectionError alone: no narrowing was refused.
func TestARefusedDialEarlyThatWasNotNarrowedKeepsTheServersError(t *testing.T) {
	addr, cfg, listen := aServerThatDroppedTheTicketsGroup(t)
	own := cfg.Clone()
	own.CurvePreferences = []tls.CurveID{tls.CurveP384}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := DialEarly(ctx, listen(), addr, own, DefaultConfig())
	if err != nil {
		t.Fatalf("DialEarly returned %v before its 0-RTT left: the test proves nothing", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if !c.offeredEarly() {
		t.Fatal("DialEarly offered no 0-RTT: the test proves nothing")
	}
	select {
	case <-c.Done():
	case <-c.HandshakeComplete():
		t.Fatal("the handshake completed: the server took P-384, the test proves nothing")
	case <-ctx.Done():
		t.Fatal("the connection did not end")
	}
	err = c.Err()
	if ce, ok := errors.AsType[*ConnectionError](err); !ok || ce.Code != transportCryptoErrorBase+alertHandshakeFailure {
		t.Fatalf("the connection ended with %v; want the server's handshake_failure (0x128)", err)
	}
	if errors.Is(err, ErrEarlyDataRejected) || errors.Is(err, errEarlyGroupRefused) {
		t.Errorf("the connection ended with %v: a ClientHello that was not narrowed was said refused for the ticket's group", err)
	}
}

// RFC 9846 §4.2.1 lets a server that shares no group with the ClientHello
// abort with handshake_failure or insufficient_security; crypto/tls sends
// the first, so the CONNECTION_CLOSE is set at the frame level here. Both
// codes end a narrowed ClientHello with an error saying the ticket's group
// was refused, whether 0-RTT left with it or not (the ticket taken
// meanwhile); the same codes elsewhere — a ClientHello that was not
// narrowed, a handshake already complete, with 0-RTT or without, an
// application close — keep the server's ConnectionError alone.
func TestARefusalOfTheTicketsGroupIsNamedForEitherAlert(t *testing.T) {
	const (
		handshakeFailure     = transportCryptoErrorBase + alertHandshakeFailure
		insufficientSecurity = transportCryptoErrorBase + alertInsufficientSecurity
	)
	tests := []struct {
		name                         string
		code                         uint64
		frame                        byte
		offered, narrowed, completed bool
		named                        bool
	}{
		{"handshake_failure to a narrowed resumption", handshakeFailure, frameConnectionClose, true, true, false, true},
		{"insufficient_security to a narrowed resumption", insufficientSecurity, frameConnectionClose, true, true, false, true},
		{"handshake_failure to a narrowed ClientHello without 0-RTT", handshakeFailure, frameConnectionClose, false, true, false, true},
		{"handshake_failure after a narrowed handshake without 0-RTT", handshakeFailure, frameConnectionClose, false, true, true, false},
		{"insufficient_security to a ClientHello not narrowed", insufficientSecurity, frameConnectionClose, true, false, false, false},
		{"insufficient_security after the handshake", insufficientSecurity, frameConnectionClose, true, true, true, false},
		{"an application close with the same code", insufficientSecurity, frameConnectionClose | 1, true, true, false, false},
		{"another alert to a narrowed resumption", transportCryptoErrorBase + 50, frameConnectionClose, true, true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := assembleConn(newTap(&fuzzSink{addr: "refused:self"}), fakeFuzzAddr("refused:peer"), []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, true, DefaultConfig())
			t.Cleanup(func() { _ = c.Close() })
			c.mu.Lock()
			c.earlyOffered, c.earlyNarrowed = tt.offered, tt.narrowed
			if tt.completed {
				close(c.hsComplete)
			}
			c.mu.Unlock()
			c.handlePeerClose(Frame{Type: tt.frame, value: tt.code})
			err := c.Err()
			ce, ok := errors.AsType[*ConnectionError](err)
			if !ok || ce.Code != tt.code {
				t.Fatalf("the connection ended with %v; want the server's ConnectionError %#x", err, tt.code)
			}
			named := errors.Is(err, ErrEarlyDataRejected) && errors.Is(err, errEarlyGroupRefused)
			if named != tt.named {
				t.Errorf("the connection ended with %v; the ticket's group said refused: %v, want %v", err, named, tt.named)
			}
			if tt.named {
				// The text says whether 0-RTT left with the narrowed ClientHello.
				head := ErrEarlyDataRejected.Error()
				if !tt.offered {
					head = errNoEarlySent.Error()
				}
				if msg := err.Error(); !strings.HasPrefix(msg, head+": ") {
					t.Errorf("the connection ended with %q; want a text that opens with %q (0-RTT offered: %v)", msg, head, tt.offered)
				}
			}
		})
	}
}

// DialEarly narrows its ClientHello to the ticket's group only for a ticket
// crypto/tls will resume with 0-RTT, which it decides after the ClientHello
// is built. A ticket it will not resume — here past its certificate's and
// its own lifetime under the client's clock — brings a full handshake
// without 0-RTT, and one narrowed to the ticket's group fails at a server
// that dropped that group where Dial, under the same clock and Config,
// connects. The ticket names X25519MLKEM768; the server takes P-256 alone.
func TestDialEarlyWithATicketCryptoTLSWillNotResumeConnectsAsDial(t *testing.T) {
	_, cfg, cache, listen, group := earlyTicketFromADial(t, ServerTLSForTest(t), nil)
	if group == tls.CurveP256 {
		t.Fatalf("setup: the first handshake negotiated %v, want a group other than P-256", group)
	}
	ticket, ok := cache.Get(cfg.ServerName)
	if !ok || ticket == nil {
		t.Fatal("setup: no ticket in the cache")
	}
	serverCfg := ServerTLSForTest(t)
	serverCfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	l, err := NewListener(listen(), serverCfg, DefaultConfig(), ListenerConfig{EarlyData: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go echoEachStream(l)
	late := cfg.Clone()
	late.ClientSessionCache = frozenTicket{key: late.ServerName, cs: ticket}
	later := time.Now().Add(30 * 24 * time.Hour)
	late.Time = func() time.Time { return later }

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	d, err := Dial(ctx, listen(), l.Addr(), late, DefaultConfig())
	if err != nil {
		t.Fatalf("setup: Dial under the same clock and Config failed: %v", err)
	}
	resumed := d.ConnectionState().DidResume
	_ = d.Close()
	if resumed {
		t.Fatal("setup: Dial resumed the ticket, the test proves nothing")
	}
	if _, err := dialEarlyOutcome(t, listen(), l.Addr(), late); err != nil {
		t.Errorf("DialEarly with a ticket crypto/tls does not resume: %v; want it to connect, as Dial does", err)
	}
}

// What DialEarly's godoc says of the group: each narrowed connection's
// ticket names the group it offered alone, so DialEarly after DialEarly
// keeps it, and a server that comes to prefer another — here
// X25519MLKEM768, after X25519 alone — gets it from a Dial, which offers
// the caller's groups; the ticket that Dial leaves names the new group,
// and the DialEarly after it sends 0-RTT under that one.
func TestDialEarlyKeepsTheTicketsGroupUntilADialMeetsTheServersNewOne(t *testing.T) {
	serverCfg := ServerTLSForTest(t)
	var upgraded atomic.Bool
	serverCfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		own := serverCfg.Clone()
		own.GetConfigForClient = nil
		own.CurvePreferences = []tls.CurveID{tls.X25519}
		if upgraded.Load() {
			own.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
		}
		return own, nil
	}
	addr, cfg, cache, listen, group := earlyTicketFromADial(t, serverCfg, nil)
	if group != tls.X25519 {
		t.Fatalf("setup: the first handshake negotiated %v, want X25519", group)
	}
	upgraded.Store(true)

	for range 2 {
		c := dialEarlyToTheEnd(t, listen(), addr, cfg)
		if st := c.ConnectionState(); !st.DidResume || !c.offeredEarly() || st.CurveID != tls.X25519 {
			t.Fatalf("DialEarly: resumed %v with 0-RTT %v on %v; want a 0-RTT resumption kept on X25519, the ticket's group", st.DidResume, c.offeredEarly(), st.CurveID)
		}
		awaitTicketNaming(t, cache, cfg.ServerName, tls.X25519)
		_ = c.Close()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	d, err := Dial(ctx, listen(), addr, cfg, DefaultConfig())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if st := d.ConnectionState(); !st.DidResume || st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("Dial: resumed %v on %v; want a resumption on X25519MLKEM768, the server's new choice", st.DidResume, st.CurveID)
	}
	awaitTicketNaming(t, cache, cfg.ServerName, tls.X25519MLKEM768)
	_ = d.Close()
	next := dialEarlyToTheEnd(t, listen(), addr, cfg)
	if st := next.ConnectionState(); !next.offeredEarly() || st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("the DialEarly after Dial: 0-RTT %v on %v; want 0-RTT on X25519MLKEM768, the group the Dial's ticket names", next.offeredEarly(), st.CurveID)
	}
}

// ticketOnce hands its ticket to the first Get and nothing after, and keeps
// nothing it is given: the ticket DialEarly looks at (earlyTLSConfig) is
// gone by the time its handshake asks for one, as when another Dial on the
// same cache takes it in between.
type ticketOnce struct {
	cs    *tls.ClientSessionState
	taken atomic.Bool
}

func (o *ticketOnce) Get(string) (*tls.ClientSessionState, bool) {
	if o.taken.Swap(true) {
		return nil, false
	}
	return o.cs, true
}

func (*ticketOnce) Put(string, *tls.ClientSessionState) {}

// A ClientHello DialEarly narrowed to the ticket's group whose ticket
// another Dial took before the handshake: crypto/tls finds no ticket, runs
// a full handshake without 0-RTT over the one group, and a server that no
// longer takes it refuses with handshake_failure. The narrowing is still
// the cause, and DialEarly's error says so, matching ErrEarlyDataRejected
// as every refusal its godoc names does; its text says no 0-RTT left,
// rather than the sentinel's, which speaks of streams none were opened on.
func TestARefusalOfTheTicketsGroupIsNamedWhenTheTicketWasTakenMeanwhile(t *testing.T) {
	addr, cfg, listen := aServerThatDroppedTheTicketsGroup(t)
	ticket, ok := cfg.ClientSessionCache.Get(cfg.ServerName)
	if !ok || ticket == nil {
		t.Fatal("setup: no ticket in the cache")
	}
	raced := cfg.Clone()
	raced.ClientSessionCache = &ticketOnce{cs: ticket}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := DialEarly(ctx, listen(), addr, raced, DefaultConfig())
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
		if c.offeredEarly() {
			t.Fatal("setup: DialEarly offered 0-RTT, the ticket was not taken meanwhile, the test proves nothing")
		}
		t.Fatal("setup: the narrowed handshake completed, the test proves nothing")
	}
	if ce, ok := errors.AsType[*ConnectionError](err); !ok || ce.Code != transportCryptoErrorBase+alertHandshakeFailure {
		t.Fatalf("DialEarly ended with %v; want the server's handshake_failure (0x128), the test proves nothing", err)
	}
	if !errors.Is(err, ErrEarlyDataRejected) || !errors.Is(err, errEarlyGroupRefused) {
		t.Errorf("DialEarly ended with %v; want ErrEarlyDataRejected saying the ticket's group was refused, over the server's ConnectionError", err)
	}
	const noEarly = "quic: DialEarly sent no 0-RTT: "
	if msg := err.Error(); strings.Contains(msg, ErrEarlyDataRejected.Error()) || !strings.HasPrefix(msg, noEarly) {
		t.Errorf("DialEarly ended with %q; want a text that opens with %q, no 0-RTT having left", msg, noEarly)
	}
}
