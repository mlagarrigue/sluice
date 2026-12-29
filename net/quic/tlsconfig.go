package quic

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"reflect"
	"sync"
)

// checkTLSConfig refuses, before anything is written, a tls.Config without
// an ALPN protocol or with a MinVersion or MaxVersion under TLS 1.3, the ones a
// QUIC handshake cannot run on and that are seen on cfg alone. Dial,
// DialEarly, accept and NewListener all pass here, so a hand-built Config
// fails once, with an error naming the field, instead of failing every
// handshake: a Listener whose Config is refused by crypto/tls answers each
// client with a CONNECTION_CLOSE that says nothing about why.
func checkTLSConfig(cfg *tls.Config) error {
	if err := requireALPN(cfg); err != nil {
		return err
	}
	return requireTLS13(cfg)
}

// checkOwnCertificates refuses a cfg whose configured chains TLS 1.3
// forbids this end to send, before any packet goes out or is answered with
// them: a leaf whose Key Usage extension lacks digitalSignature (RFC 9846
// §4.5.1.2) and a chain member signed with SHA-1 (§4.3.3), the self-signed
// anchor excepted since no peer verifies its signature. The rules hold for
// a client's chain under mutual authentication as for a server's. crypto/tls
// reads neither, and a conformant peer refuses the chain mid-handshake,
// where this end can only close and the operator learns nothing of the
// cause. What GetCertificate, GetClientCertificate or GetConfigForClient
// return is not seen here, nor is the peer's signature_algorithms_cert,
// which only crypto/tls sees. A
// certificate that does not parse is left to crypto/tls: this is the
// operator's configuration, not bytes from the network, so one parser
// reporting it is enough.
func checkOwnCertificates(cfg *tls.Config) error {
	for i := range cfg.Certificates {
		cert := &cfg.Certificates[i]
		for j, der := range cert.Certificate {
			c := cert.Leaf
			if j > 0 || c == nil {
				var err error
				if c, err = x509.ParseCertificate(der); err != nil {
					continue
				}
			}
			if err := checkServedCertificate(c, j == 0); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkServedCertificate is checkOwnCertificates's rule for one
// certificate of a chain, leaf saying whether it is the first.
func checkServedCertificate(c *x509.Certificate, leaf bool) error {
	if leaf && c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("%w: certificate %q has a Key Usage without digitalSignature (RFC 9846 §4.5.1.2)", ErrQUIC, c.Subject)
	}
	switch c.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		// A self-issued member above the leaf is the anchor, whose
		// signature no client verifies (nor does crypto/x509, which
		// refuses SHA-1 outright — so issuer and subject tell, not a
		// verification).
		if leaf || !bytes.Equal(c.RawIssuer, c.RawSubject) {
			return fmt.Errorf("%w: certificate %q is signed with SHA-1 (RFC 9846 §4.3.3)", ErrQUIC, c.Subject)
		}
	}
	return nil
}

// clientTLSConfig is cfg as a client handshake uses it: the caller's own
// when it carries no session cache, otherwise a copy whose cache hands each
// ticket out once (singleUseSessionCache). The copy leaves the caller's
// Config untouched — it may be shared with other dialers, or with a TCP
// listener.
func clientTLSConfig(cfg *tls.Config) *tls.Config {
	if cfg.ClientSessionCache == nil {
		return cfg
	}
	c := cfg.Clone()
	c.ClientSessionCache = singleUseSessionCache{inner: cfg.ClientSessionCache}
	return c
}

// singleUseSessionCache hands each session out once: RFC 9001 §4.5 and RFC
// 8446 Appendix C.4 have a client not reuse a ticket, since a ticket seen
// twice on the path ties the two connections together for any observer.
// crypto/tls's own LRU cache keeps an entry across any number of Gets, so
// the entry is removed as it is taken — Put with a nil session is the
// interface's way to remove — and the ticket the server issues on the
// resumed connection puts the next one in. An inner cache that ignores the
// removal reuses tickets, which is then its caller's decision. Safe for
// concurrent use when the inner cache is, as the interface requires.
type singleUseSessionCache struct{ inner tls.ClientSessionCache }

// cacheLocks makes taking a ticket — the Get and the Put(nil) that removes
// it — one step for every Dial on one cache, and DialEarly's look at the
// ticket it will resume (earlyTLSConfig, a Get and a Put back) another. Two
// Dials sharing a cache each wrap it in a singleUseSessionCache of their own,
// so the lock cannot live in the wrapper. Without it two ClientHellos built
// at once would read the same ticket before either removed it, and the second
// connection present it again. One lock per cache, not one for the package: a
// cache whose Get blocks holds its own Dials, as crypto/tls's would, and no
// other cache's. The table keeps a lock while someone holds or waits for it,
// so it holds as many entries as there are caches in use at once.
var cacheLocks = lockTable{locks: map[any]*cacheLock{}}

type lockTable struct {
	mu    sync.Mutex
	locks map[any]*cacheLock
}

type cacheLock struct {
	sync.Mutex
	users int // holding or waiting, under lockTable.mu
}

// lock takes cache's lock and returns its release. A cache whose value is
// not comparable — a struct holding a slice, say — cannot key the table:
// every such cache shares one lock, the package-wide lock of before.
func (t *lockTable) lock(cache tls.ClientSessionCache) (unlock func()) {
	var key any = cache
	if !reflect.ValueOf(cache).Comparable() {
		key = reflect.TypeFor[lockTable]()
	}
	t.mu.Lock()
	l := t.locks[key]
	if l == nil {
		l = &cacheLock{}
		t.locks[key] = l
	}
	l.users++
	t.mu.Unlock()
	l.Lock()
	return func() {
		l.Unlock()
		t.mu.Lock()
		l.users--
		if l.users == 0 {
			delete(t.locks, key)
		}
		t.mu.Unlock()
	}
}

func (c singleUseSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	defer cacheLocks.lock(c.inner)()
	cs, ok := c.inner.Get(key)
	if !ok {
		return nil, false
	}
	c.inner.Put(key, nil)
	return sessionCopy(cs), true
}

// sessionCopy is cs over a copy of its session: the connection that resumes
// from it may decline the ticket's 0-RTT (handleTLSEvent, under Dial) by
// clearing SessionState.EarlyData, and the session a cache that ignores
// removals keeps must not lose its 0-RTT to that. A session that cannot be
// read back is handed out as it is.
func sessionCopy(cs *tls.ClientSessionState) *tls.ClientSessionState {
	ticket, state, err := cs.ResumptionState()
	if err != nil || state == nil {
		return cs
	}
	own := *state
	if cp, err := tls.NewResumptionState(ticket, &own); err == nil {
		return cp
	}
	return cs
}

// Put stores under the same lock, so that a ticket arriving between
// another Dial's Get and its removal is not the one removed.
func (c singleUseSessionCache) Put(key string, cs *tls.ClientSessionState) {
	defer cacheLocks.lock(c.inner)()
	c.inner.Put(key, cs)
}

// requireALPN refuses a tls.Config that names no application protocol. QUIC
// mandates ALPN (RFC 9001 §8.1): against a conformant peer the handshake
// would fail anyway, mid-flight, with a bare no_application_protocol alert —
// refusing at construction turns that interoperability trap into an error
// that names the missing field.
func requireALPN(cfg *tls.Config) error {
	if cfg == nil || len(cfg.NextProtos) == 0 {
		return fmt.Errorf("%w: tls.Config.NextProtos is empty — RFC 9001 §8.1 requires ALPN "+
			"(a conformant peer ends such a handshake with no_application_protocol)", ErrQUIC)
	}
	return nil
}

// requireTLS13 refuses a tls.Config whose MinVersion is below TLS 1.3 — the
// zero value of a Config built by hand included — or whose MaxVersion is set
// and below it, which leaves no version to speak. QUIC uses TLS 1.3 only
// (RFC 9001 §4.2), and crypto/tls enforces it when the handshake starts
// ([tls.QUICConn.Start]), where a Listener can only close the connection
// and the client learns nothing of the cause. The Config is refused, not
// corrected: it is the caller's, and may be shared with a TCP listener
// that still wants TLS 1.2.
func requireTLS13(cfg *tls.Config) error {
	if cfg.MinVersion < tls.VersionTLS13 {
		return fmt.Errorf("%w: tls.Config.MinVersion must be tls.VersionTLS13 — QUIC uses TLS 1.3 only "+
			"(RFC 9001 §4.2), and crypto/tls refuses a lower minimum at handshake", ErrQUIC)
	}
	if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13 {
		return fmt.Errorf("%w: tls.Config.MaxVersion %#x is below tls.VersionTLS13 — QUIC uses TLS 1.3 only "+
			"(RFC 9001 §4.2), and no handshake can complete under a lower maximum", ErrQUIC, cfg.MaxVersion)
	}
	return nil
}

// serverTLSConfig is cfg as a Listener's handshakes use it: cfg itself,
// unless it has a GetConfigForClient, whose returned Config no constructor
// sees. Then a copy of cfg whose GetConfigForClient holds what the caller's
// returns to TLS 1.3, on a copy of its own when its MinVersion is lower or its
// MaxVersion is set below it: QUIC
// speaks TLS 1.3 only (RFC 9001 §4.2), and a returned Config without
// MinVersion negotiated TLS 1.2 with a ClientHello offering nothing newer,
// which then failed inside crypto/tls where RFC 9846 Appendix E.2 (EID 9040)
// wants protocol_version. The returned Config is corrected rather than
// refused, as requireTLS13 refuses the Listener's: it exists only for this
// handshake, and refusing it would end the handshake for a client that
// does offer TLS 1.3.
//
// The copy is taken once, by NewListener, with the session ticket keys cfg
// holds then: keys rotated on cfg afterwards do not reach it, which
// NewListener's documentation says.
func serverTLSConfig(cfg *tls.Config) *tls.Config {
	inner := cfg.GetConfigForClient
	if inner == nil {
		return cfg
	}
	c := cfg.Clone()
	c.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		got, err := inner(hello)
		if err != nil || got == nil || got.MinVersion >= tls.VersionTLS13 && (got.MaxVersion == 0 || got.MaxVersion >= tls.VersionTLS13) {
			return got, err
		}
		own := got.Clone()
		own.MinVersion = tls.VersionTLS13
		if own.MaxVersion != 0 && own.MaxVersion < tls.VersionTLS13 {
			// A cap under the raised floor leaves no version at all.
			own.MaxVersion = tls.VersionTLS13
		}
		return own, nil
	}
	return c
}
