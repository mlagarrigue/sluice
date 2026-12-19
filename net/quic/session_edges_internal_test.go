package quic

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// The peer's close reads with its reason when it gave one, without when it
// did not.
func TestConnectionErrorText(t *testing.T) {
	e := &ConnectionError{Code: 0x10}
	if got, want := e.Error(), "quic: the peer closed the connection: transport code 0x10"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	e = &ConnectionError{Code: 0x10, Application: true, Reason: "bye"}
	if got, want := e.Error(), `quic: the peer closed the connection: application code 0x10 "bye"`; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

// 2^62-1 is a code a frame carries.
func TestCheckCodeAtTheVarintBound(t *testing.T) {
	if err := checkCode("Close", varint.Max); err != nil {
		t.Errorf("checkCode(2^62-1) = %v", err)
	}
	if err := checkCode("Close", varint.Max+1); err == nil {
		t.Error("checkCode(2^62) accepted")
	}
}

type sinkPC struct {
	net.PacketConn
	writes int
}

func (p *sinkPC) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.writes++
	return len(b), nil
}

// A closing connection answers the 1st, 2nd and 4th datagram, each time
// within three times what it received — the bound itself included — and
// not past it.
func TestClosingAnswersAtItsCountsAndBudget(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}
	closing := func(pc net.PacketConn) *Conn {
		c := &Conn{}
		c.closing.active.Store(true)
		c.closing.datagrams = [][]byte{make([]byte, 12)}
		c.closing.via, c.closing.to, c.closing.nextReply = pc, peer, 1
		return c
	}

	pc := &sinkPC{}
	c := closing(pc)
	var got []int
	for range 4 {
		c.answerClosing(make([]byte, 4), peer)
		got = append(got, pc.writes)
	}
	if !slices.Equal(got, []int{1, 2, 2, 3}) {
		t.Errorf("closes sent after each of four 4-byte datagrams: %v, want [1 2 2 3]", got)
	}

	pc = &sinkPC{}
	c = closing(pc)
	c.answerClosing(make([]byte, 3), peer)
	if pc.writes != 0 {
		t.Error("a 12-byte close answered a 3-byte datagram")
	}
}

// wantHandshakeTimeout fails unless err is the error of a handshake past
// its deadline: ErrQUIC, as every handshake that does not complete,
// and os.ErrDeadlineExceeded, as a deadline passed — never the error
// of a context that abandoned the handshake.
func wantHandshakeTimeout(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrQUIC) || !errors.Is(err, os.ErrDeadlineExceeded) || strings.Contains(fmt.Sprint(err), "abandoned") {
		t.Errorf("%s = %v: ErrQUIC %v, os.ErrDeadlineExceeded %v; want both, and no context abandoned",
			what, err, errors.Is(err, ErrQUIC), errors.Is(err, os.ErrDeadlineExceeded))
	}
}

// A handshake that outlives the budget this package chose ends as a
// timeout, not as a context abandoned, with one error whichever check
// sees the deadline first: the top of the loop, or the read waiting on
// it. The read's own os.ErrDeadlineExceeded used to go out bare, without
// ErrQUIC, where the top of the loop said ErrQUIC alone.
func TestHandshakePastItsBudget(t *testing.T) {
	silent := loopbackSocket(t)
	c, err := newClientConn(context.Background(), loopbackSocket(t), silent.LocalAddr(), ClientTLSForTest(), DefaultConfig(), false)
	if err != nil {
		t.Fatal(err)
	}
	c.handshakeBudget = 300 * time.Millisecond
	err = c.handshake(context.Background())
	wantHandshakeTimeout(t, "handshake", err)
	wantHandshakeTimeout(t, "Err", c.Err())
}

// A Listener's handshake past HandshakeTimeout ends with the same error as
// a client's, whichever check sees the deadline: an Initial that brings no
// ClientHello leaves the server connection waiting until then. Left
// silent, the connection's read sees the deadline first. Fed, the top of
// the handshake loop does: the deadline is moved to the past once the
// handshake has set it, as when a datagram's processing runs past it, and
// the same Initial comes again every 10 ms, read and dropped as a
// duplicate, so that a read returns before its own timer fires, the one
// armed on the deadline as it was.
func TestAListenerHandshakePastItsTimeout(t *testing.T) {
	for _, fed := range []bool{false, true} {
		t.Run(fmt.Sprintf("fed=%v", fed), func(t *testing.T) {
			timeout := 200 * time.Millisecond
			if fed {
				timeout = 2 * time.Second // the read's timer, which the feed must beat
			}
			l, _ := newInternalUDPListener(t, "udp", "127.0.0.1:0", ListenerConfig{HandshakeTimeout: timeout})
			initial := sealedClientInitial(t, []byte("odcid-to"), []byte("cscid-to"))
			from := loopbackSocket(t).LocalAddr()
			l.dispatch(initial, from, l.pc, 0)
			var c *Conn
			l.mu.Lock()
			for pc := range l.pendingConns {
				c = pc
			}
			l.mu.Unlock()
			if c == nil {
				t.Fatal("setup: the Initial opened no handshake")
			}
			limit := time.After(5 * time.Second)
			if fed {
				for set := false; !set; {
					c.mu.Lock()
					if set = !c.hsStart.IsZero(); set {
						c.hsDeadline = c.hsStart
					}
					c.mu.Unlock()
					select {
					case <-limit:
						t.Fatal("setup: the handshake never set its deadline")
					case <-time.After(time.Millisecond):
					}
				}
			}
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for ended := false; !ended; {
				select {
				case <-c.Done():
					ended = true
				case <-tick.C:
					if fed {
						l.dispatch(initial, from, l.pc, 0)
					}
				case <-limit:
					t.Fatal("the handshake outlived its HandshakeTimeout")
				}
			}
			wantHandshakeTimeout(t, "Err", c.Err())
		})
	}
}

// A ServerHello is a HelloRetryRequest when its Random is the fixed one,
// read from 38 bytes on; a shorter start is not one.
func TestHelloRetryRequestAtItsLength(t *testing.T) {
	b := append([]byte{2, 0, 0, 0, 3, 3}, helloRetryRequestRandom...)
	if !isHelloRetryRequest(b) {
		t.Error("38 bytes of HelloRetryRequest not recognised")
	}
	if isHelloRetryRequest(b[:len(b)-1]) || isHelloRetryRequest(b[:3]) {
		t.Error("a short start read as a HelloRetryRequest")
	}
}

// takingCache removes what Get returns, as some caches do.
type takingCache map[string]*tls.ClientSessionState

func (c takingCache) Get(k string) (*tls.ClientSessionState, bool) {
	cs, ok := c[k]
	delete(c, k)
	return cs, ok
}

func (c takingCache) Put(k string, cs *tls.ClientSessionState) {
	if cs == nil {
		delete(c, k)
		return
	}
	c[k] = cs
}

func earlySession(t *testing.T, group tls.CurveID) *tls.ClientSessionState {
	t.Helper()
	cs, err := tls.NewResumptionState([]byte("ticket"), &tls.SessionState{EarlyData: true, Extra: [][]byte{groupEntry(group)}})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// DialEarly offers the remembered group when the caller named none, puts
// back the ticket it looked at, and keeps the caller's groups when they
// leave the remembered one out. The ticket is a server's, which crypto/tls
// resumes with 0-RTT: only for such a ticket does DialEarly narrow.
func TestEarlyConfigOffersTheRememberedGroup(t *testing.T) {
	_, landed, ticketCache, _, group := earlyTicketFromADial(t, ServerTLSForTest(t), nil)
	ticket, ok := ticketCache.Get(landed.ServerName)
	if !ok || ticket == nil {
		t.Fatal("setup: no ticket in the cache")
	}
	cache := takingCache{landed.ServerName: ticket}
	cfg := ClientTLSForTest()
	cfg.ClientSessionCache = cache
	got, early := earlyTLSConfig(cfg)
	if got == cfg || !early || !slices.Equal(got.CurvePreferences, []tls.CurveID{group}) {
		t.Errorf("with no groups named: %v, want %v", got.CurvePreferences, group)
	}
	if _, ok := cache[cfg.ServerName]; !ok {
		t.Error("the ticket looked at was not put back")
	}
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	if got, early := earlyTLSConfig(cfg); got != cfg || !early {
		t.Errorf("a group the caller left out was offered: %v", got.CurvePreferences)
	}
}

// A ticket without the server's parameters sends no 0-RTT (handleTLSEvent
// declines it), so DialEarly does not narrow its ClientHello for it: the
// caller's groups go out as Dial would send them. The ticket is a server's,
// which crypto/tls resumes with 0-RTT, its parameters entry taken out.
func TestEarlyConfigKeepsTheGroupsForATicketWithoutTheServersParameters(t *testing.T) {
	_, landed, ticketCache, _, _ := earlyTicketFromADial(t, ServerTLSForTest(t), nil)
	cs, ok := ticketCache.Get(landed.ServerName)
	if !ok || cs == nil {
		t.Fatal("setup: no ticket in the cache")
	}
	ticket, state, err := cs.ResumptionState()
	if err != nil || state == nil || !state.EarlyData {
		t.Fatalf("setup: the ticket allows no 0-RTT: %v", err)
	}
	if _, ok := rememberedParams(state.Extra); !ok {
		t.Fatal("setup: the ticket carries no parameters to take out, the test proves nothing")
	}
	state.Extra = slices.DeleteFunc(state.Extra, func(e []byte) bool { return bytes.HasPrefix(e, rememberedMagic) })
	if cs, err = tls.NewResumptionState(ticket, state); err != nil {
		t.Fatal(err)
	}
	cfg := ClientTLSForTest()
	cfg.ClientSessionCache = takingCache{landed.ServerName: cs}
	if got, early := earlyTLSConfig(cfg); got != cfg || !early {
		t.Errorf("a ticket without the server's parameters narrowed the ClientHello to %v (0-RTT %v); want the caller's groups, with 0-RTT left to the handshake", got.CurvePreferences, early)
	}
}

// A ticket crypto/tls resumes without 0-RTT, its ALPN not in NextProtos
// (crypto/tls offers early_data only for the application protocol the
// ticket was issued under), leaves tlsCfg as it is, as Dial would have it:
// DialEarly narrows only a ClientHello that offers 0-RTT. The same ticket
// under its own ALPN is narrowed, so the answer comes from that branch
// of earlyTLSConfig and from no other one.
func TestEarlyConfigKeepsTheGroupsForATicketResumedWithoutZeroRTT(t *testing.T) {
	_, landed, ticketCache, _, group := earlyTicketFromADial(t, ServerTLSForTest(t), nil)
	ticket, ok := ticketCache.Get(landed.ServerName)
	if !ok || ticket == nil {
		t.Fatal("setup: no ticket in the cache")
	}
	cfg := ClientTLSForTest()
	cfg.ClientSessionCache = takingCache{landed.ServerName: ticket}
	if got, _ := earlyTLSConfig(cfg); got == cfg || !slices.Equal(got.CurvePreferences, []tls.CurveID{group}) {
		t.Fatalf("setup: under the ticket's own ALPN the groups are %v, want %v alone; the test proves nothing", got.CurvePreferences, group)
	}
	cfg.NextProtos = []string{"hq"}
	if got, early := earlyTLSConfig(cfg); got != cfg || !early {
		t.Errorf("a ticket resumed without 0-RTT narrowed the ClientHello to %v (0-RTT %v); want tlsCfg as it is", got.CurvePreferences, early)
	}
}

// countingKeyLog counts the lines crypto/tls writes to a key log.
type countingKeyLog struct{ writes atomic.Int64 }

func (k *countingKeyLog) Write(p []byte) (int, error) {
	k.writes.Add(1)
	return len(p), nil
}

// countingRand counts the reads crypto/tls makes of a Config's Rand.
type countingRand struct{ reads atomic.Int64 }

func (r *countingRand) Read(p []byte) (int, error) {
	r.reads.Add(1)
	return rand.Read(p)
}

// The ClientHello offersEarly builds to ask crypto/tls about 0-RTT never
// leaves the process, so nothing of it reaches the caller's Config: no
// read of its source of randomness, which the real ClientHello draws from
// (offersEarly clears Rand), and no line in its key log, for a secret no
// connection uses — crypto/tls (Go 1.26 and 1.27) writes the key log only
// once the server has answered, so offersEarly leaves KeyLogWriter as it
// is; a release that logs the 0-RTT secret on the ClientHello turns this
// red, and offersEarly then clears KeyLogWriter too.
func TestOffersEarlyLeavesTheCallersKeyLogAndRandAlone(t *testing.T) {
	_, landed, ticketCache, _, group := earlyTicketFromADial(t, ServerTLSForTest(t), nil)
	cs, ok := ticketCache.Get(landed.ServerName)
	if !ok || cs == nil {
		t.Fatal("setup: no ticket in the cache")
	}
	keyLog, random := &countingKeyLog{}, &countingRand{}
	cfg := ClientTLSForTest()
	cfg.CurvePreferences = []tls.CurveID{group}
	cfg.KeyLogWriter, cfg.Rand = keyLog, random
	if !offersEarly(cfg, cs) {
		t.Fatal("setup: crypto/tls offers no 0-RTT under the ticket, the test proves nothing")
	}
	if n := keyLog.writes.Load(); n != 0 {
		t.Errorf("the caller's key log took %d lines from the ClientHello offersEarly built", n)
	}
	if n := random.reads.Load(); n != 0 {
		t.Errorf("the caller's Rand was read %d times for the ClientHello offersEarly built", n)
	}
}

// A certificate's parsed Leaf is the one checked, as crypto/tls uses it.
func TestOwnCertificateCheckReadsTheLeaf(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{[]byte("not DER")},
		Leaf:        &x509.Certificate{KeyUsage: x509.KeyUsageCertSign},
	}}}
	if err := checkOwnCertificates(cfg); err == nil {
		t.Error("a leaf without digitalSignature passed")
	}
}

// keepingCache ignores removals.
type keepingCache struct{ cs *tls.ClientSessionState }

func (c *keepingCache) Get(string) (*tls.ClientSessionState, bool) { return c.cs, c.cs != nil }
func (c *keepingCache) Put(_ string, cs *tls.ClientSessionState) {
	if cs != nil {
		c.cs = cs
	}
}

// What the single-use cache hands out is a copy: a connection that clears
// its 0-RTT leaves the session a removal-ignoring cache keeps untouched.
func TestSingleUseCacheHandsOutACopy(t *testing.T) {
	inner := &keepingCache{cs: earlySession(t, tls.X25519)}
	got, ok := singleUseSessionCache{inner: inner}.Get("h")
	if !ok {
		t.Fatal("no session")
	}
	_, st, _ := got.ResumptionState()
	st.EarlyData = false
	if _, kept, _ := inner.cs.ResumptionState(); !kept.EarlyData {
		t.Error("clearing the copy's 0-RTT cleared the cached session's")
	}
}

// A config GetConfigForClient returns at TLS 1.3 already is used as it is:
// its live session ticket keys, not a copy's.
func TestServerConfigKeepsATLS13Answer(t *testing.T) {
	own := &tls.Config{MinVersion: tls.VersionTLS13}
	c := serverTLSConfig(&tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return own, nil }})
	if got, err := c.GetConfigForClient(nil); err != nil || got != own {
		t.Errorf("GetConfigForClient = %p, %v; want the TLS 1.3 config itself", got, err)
	}
}

// A chain is over at exactly seven days.
func TestTicketChainEndsAtItsBound(t *testing.T) {
	now := time.Now()
	if _, ok := (&Conn{ticketChainOrigin: now.Add(-maxTicketChain)}).ticketOptions(now); ok {
		t.Error("a ticket issued at the chain's seven days")
	}
	if _, ok := (&Conn{ticketChainOrigin: now.Add(-maxTicketChain + time.Nanosecond)}).ticketOptions(now); !ok {
		t.Error("no ticket a nanosecond before the chain's end")
	}
}

// An entry forgotten frees its slot, the oldest or one behind a live entry
// the sweep stops at.
func TestSpentTokenForgottenFreesItsSlot(t *testing.T) {
	now := time.Now()
	for _, held := range [][]string{{"a"}, {"x", "a"}} {
		s := spentTokens{max: len(held), failClosed: true}
		for _, id := range held {
			if !s.consume([]byte(id), now, now.Add(time.Minute)) {
				t.Fatalf("%v: %s refused", held, id)
			}
		}
		s.forget([]byte("a"))
		if !s.consume([]byte("b"), now, now.Add(time.Minute)) {
			t.Errorf("%v: the slot of a forgotten entry stayed taken", held)
		}
	}
}

// A token that is a valid MAC over nothing was issued here and is short,
// not foreign.
func TestRetryTokenThatIsItsMACAlone(t *testing.T) {
	key := [32]byte{1}
	mac := hmac.New(sha256.New, key[:]).Sum(nil)
	_, err := verifyRetryToken(mac, key, time.Minute, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}, time.Now())
	if !errors.Is(err, ErrTruncated) || errors.Is(err, errForeignToken) {
		t.Errorf("verifyRetryToken(MAC alone) = %v, want ErrTruncated", err)
	}
	if bytes.Equal(mac, nil) {
		t.Fatal("no MAC")
	}
}

// A reservation given back costs the admissions made since, not the
// register's size: releases are as frequent as resumptions without 0-RTT, and
// the register holds every ticket of a window.
func TestForgettingALateAdmissionDoesNotWalkTheRegister(t *testing.T) {
	const held = 10_000
	now := time.Now()
	s := spentTokens{max: held + 1, failClosed: true}
	for i := range held {
		s.consume([]byte{byte(i >> 8), byte(i)}, now, now.Add(time.Minute))
	}
	s.consume([]byte("late"), now, now.Add(time.Minute))
	s.forget([]byte("late"))
	if s.visits != 1 {
		t.Errorf("forgetting the latest of %d admissions read %d of them, want 1", held, s.visits)
	}
}
