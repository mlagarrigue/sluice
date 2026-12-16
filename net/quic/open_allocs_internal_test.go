package quic

import "testing"

// Opening a packet allocates its copy of the packet and nothing else: the
// nonce and the header-protection mask go through interfaces, and a local of
// either escaped — two more allocations per packet received, a forged one
// included.
func TestOpenAllocatesThePacketCopyAlone(t *testing.T) {
	secrets, err := initialSecrets([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := newPacketSealer(secrets.Server)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := newPacketOpener(secrets.Server)
	if err != nil {
		t.Fatal(err)
	}
	// A short header: the first byte, an eight-byte connection ID, a
	// four-byte packet number.
	header := []byte{0x43, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 7}
	const pn, pnOffset, pnLen = 7, 9, 4
	packet, err := sealer.Seal(nil, header, make([]byte, 1200), pn, pnOffset, pnLen)
	if err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(100, func() {
		if _, got, err := opener.Open(packet, pnOffset, 0); err != nil || got != pn {
			t.Fatalf("Open = packet %d, %v, want packet %d", got, err, pn)
		}
	})
	if allocs != 1 {
		t.Errorf("opening a packet allocates %.0f times, want once, its copy", allocs)
	}
}
