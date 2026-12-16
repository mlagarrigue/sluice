package quic

import (
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/mlagarrigue/sluice/internal/varint"
)

// RFC 9000 §18.2 on this endpoint's own announcement: max_udp_payload_size
// below 1200 is invalid, and a conforming peer would close the handshake
// with TRANSPORT_PARAMETER_ERROR — so check refuses it before any peer
// sees it, and a field left at zero goes on the wire as 1452, never as 0.
func TestMaxUDPPayloadSizeIsAnnouncedWithin18_2(t *testing.T) {
	for _, n := range []uint64{1, 1199, 65528} {
		p := DefaultConfig()
		p.MaxUDPPayloadSize = n
		if err := p.check(); err == nil {
			t.Errorf("MaxUDPPayloadSize %d passed check; §18.2 bounds it to 1200..65527", n)
		}
	}
	for _, n := range []uint64{1200, 65527} {
		p := DefaultConfig()
		p.MaxUDPPayloadSize = n
		if err := p.check(); err != nil {
			t.Errorf("MaxUDPPayloadSize %d was refused: %v", n, err)
		}
	}

	p := DefaultConfig()
	p.MaxUDPPayloadSize = 0
	if err := p.check(); err != nil {
		t.Fatalf("MaxUDPPayloadSize 0 (meaning 1452) was refused: %v", err)
	}
	again, err := parseParameters(appendParameters(nil, p.TransportParameters))
	if err != nil {
		t.Fatalf("a zero MaxUDPPayloadSize was announced as something a peer refuses: %v", err)
	}
	if again.MaxUDPPayloadSize != pmtuCommonSize {
		t.Errorf("a zero MaxUDPPayloadSize was announced as %d, want %d", again.MaxUDPPayloadSize, pmtuCommonSize)
	}
}

// RFC 9000 §18.2 on the peer's announcement: 0 is a value below 1200, not
// the absence the 65527 default stands in for.
func TestMaxUDPPayloadSizeZeroIsAParameterError(t *testing.T) {
	for _, n := range []uint64{0, 1199} {
		_, err := parseParameters(appendParam(nil, paramMaxUDPPayloadSize, varint.Append(nil, n)))
		wantCode(t, err, transportParameterError, "max_udp_payload_size announced at "+strconv.FormatUint(n, 10))
	}
	p, err := parseParameters(appendParam(nil, paramMaxUDPPayloadSize, varint.Append(nil, 1200)))
	if err != nil || p.MaxUDPPayloadSize != 1200 {
		t.Errorf("max_udp_payload_size 1200 parsed as %d, %v; want 1200 accepted", p.MaxUDPPayloadSize, err)
	}
}

// RFC 9000 §18.2: "The default for this parameter is the maximum permitted
// UDP payload of 65527." A peer that omits it reads everything, and the
// path search's ceiling is this end's own, not 0.
func TestAbsentMaxUDPPayloadSizeDefaultsTo65527(t *testing.T) {
	p, err := parseParameters(nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.MaxUDPPayloadSize != pmtuMaxSize {
		t.Errorf("absent max_udp_payload_size read as %d, want the default %d", p.MaxUDPPayloadSize, pmtuMaxSize)
	}

	// A client's block without the parameter, as the server conn expects
	// it (initial_source_connection_id is what handlePeerParameters checks).
	raw := appendParam(nil, paramInitialSourceCID, []byte{1, 2, 3, 4})
	raw = appendParam(raw, paramInitialMaxData, varint.Append(nil, 1<<20))
	c := boundsConn(t, false)
	if err := c.handlePeerParameters(raw); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	ceiling := c.pmtuCeilingLocked()
	c.mu.Unlock()
	if ceiling != pmtuCommonSize {
		t.Errorf("path search ceiling = %d facing a peer that omits max_udp_payload_size, want this end's own %d", ceiling, pmtuCommonSize)
	}
}

// LocalParameters is what the peer read: a field left at its default, or
// finer than the wire carries it, comes back as it was announced.
func TestLocalParametersAreTheOnesThePeerReads(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxUDPPayloadSize = 0                    // announced as 1452
	cfg.ActiveConnIDLimit = 0                    // announced as 4
	cfg.MaxIdleTimeout = 1500 * time.Microsecond // announced in milliseconds
	cfg.DisableActiveMigration = true
	c := assembleConn(&recordingPC{addr: "params:self"}, fakeFuzzAddr("params:peer"),
		[]byte("dcid0000"), []byte("scid0000"), true, cfg)
	read, err := parseParameters(appendParameters(nil, c.params.TransportParameters))
	if err != nil {
		t.Fatal(err)
	}
	local, peer := reflect.ValueOf(c.LocalParameters()), reflect.ValueOf(read)
	for _, f := range reflect.VisibleFields(local.Type()) {
		if !f.IsExported() {
			continue
		}
		if l, p := local.FieldByIndex(f.Index), peer.FieldByIndex(f.Index); !l.Equal(p) {
			t.Errorf("LocalParameters().%s = %v, the peer read %v", f.Name, l, p)
		}
	}
}
