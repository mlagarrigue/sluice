// Package udp is experimental, as the [quic] package it serves is: it opens
// UDP sockets configured the way a QUIC endpoint needs them, which [net]
// alone cannot express.
//
// RFC 9000 §14 forbids IP fragmentation of QUIC datagrams and asks that the
// IPv4 Don't Fragment bit be set "if possible"; §9.7 asks that IPv6 flow
// labels follow RFC 6437, one label per path. Both are socket options with
// a different name on every operating system and no portable spelling in
// the standard library, so they live here: [Listen] opens a socket with the
// options applied, [Configure] applies them to a socket the caller already
// has.
//
// The [quic] package takes a [net.PacketConn] and never opens one, but it
// does set these options on a [*net.UDPConn] it is given: Dial, NewListener
// and Conn.Rebind call [Configure] on it. Where that fails, the connection
// does not search the path for a larger datagram and stays at 1200 bytes. A
// socket of another type is left as the caller configured it.
//
// # What each platform does
//
//   - Linux: IP_MTU_DISCOVER / IPV6_MTU_DISCOVER set to the PROBE mode. The
//     kernel sets DF and refuses, with EMSGSIZE at send time, a datagram
//     larger than the outgoing interface MTU — the error reaches the
//     caller's WriteTo rather than the wire — while ignoring the path MTU
//     it has cached for the destination, which an unauthenticated ICMP
//     writes and RFC 9000 §14.2.1 forbids acting on below 1200 bytes; the
//     [quic] package searches the path itself. IPV6_AUTOFLOWLABEL is set
//     on IPv6 sockets so the kernel assigns a flow label from the flow
//     hash of each datagram, which gives one label per peer address and a
//     fresh one when the peer moves (§9.7). Tested here.
//   - macOS: IP_DONTFRAG / IPV6_DONTFRAG. The kernel refuses, with
//     EMSGSIZE at send time, a datagram larger than the outgoing interface
//     MTU. No flow-label control exists; the label stays whatever the
//     kernel chooses. Tested here. A path MTU the kernel holds for the
//     destination below 1200 bytes — kept in its host route, where an ICMP
//     Fragmentation Needed writes it — does not refuse the 1200-byte
//     datagram, so no option like PROBE is needed: CI installs a host
//     route of MTU 600 and sends through it (pmtu_cache_darwin_test.go).
//     On macOS 12 to 14, a dual-stack socket (network "udp" on an
//     unspecified address) accepts IPV6_DONTFRAG but sends to an IPv4 peer
//     without DF, and [Configure] still returns nil: the kernel offers
//     nothing to set there. Separate "udp4" and "udp6" sockets do carry it;
//     otherwise, the [quic] package does not search the path with its
//     Config.MaxDatagramSize at 1200. Read in the XNU sources, where
//     macOS 15 fixes it; not run here.
//   - Windows: IP_DONTFRAGMENT / IPV6_DONTFRAG. Winsock refuses, with
//     WSAEMSGSIZE at send time, a datagram larger than the outgoing
//     interface MTU. No flow-label control exists. SIO_UDP_CONNRESET is
//     turned off, best-effort, so an ICMP port-unreachable for an earlier
//     send no longer surfaces as WSAECONNRESET on the next read. Tested
//     here. DF is set through IP_MTU_DISCOVER / IPV6_MTU_DISCOVER at
//     IP_PMTUDISC_PROBE, which Winsock documents as refusing only past the
//     interface MTU and ignoring the path MTU it holds for the destination;
//     IP_DONTFRAGMENT takes over on a stack without the mode. The mode is
//     read back here; its effect on a cached path MTU is Winsock's
//     documented one, not measured, since no route MTU stands in for the
//     cache on Windows and filling it would take a forged ICMP.
//   - Anything else: [Configure] returns [errors.ErrUnsupported] and
//     changes nothing. The socket still works; it just may be fragmented,
//     and the [quic] package then keeps its datagrams at 1200 bytes rather
//     than search the path (RFC 8899 §3).
//
// [EnablePacketInfo], [PacketDestination] and [AppendPacketSource] are the
// second concern: a socket bound to the unspecified address learning which
// of the host's addresses a datagram reached, and answering from it.
// Linux, Darwin and Windows.
//
// Setting DF is the prerequisite for path MTU discovery (§14.2): the
// transport's probes (DPLPMTUD, §14.3) would prove nothing about the path
// if a router could fragment them. The flow label is a SHOULD
// and is applied where the platform allows, never reported as an error
// where it does not.
//
// The guide: docs/guide/experimental.md.
package udp

import (
	"fmt"
	"net"
	"net/netip"
)

// ReceiveBuffer is the receive buffer [Listen] asks for, 7 MiB. A burst a
// QUIC peer sends at line rate — a congestion window's worth — lands in
// the socket faster than the connection decrypts and parses it, and what
// the buffer cannot hold the kernel drops, which the connection reads as
// loss and answers by sending less. Measured on loopback, six rounds of
// twenty bursts each (BenchmarkUDPReceiveBurst, docs/benchmarks.md): at the
// kernel's default buffer (net.core.rmem_default, 208 KiB on most
// distributions), a reader that spends 2µs per datagram — net/quic's
// receive path costs 1.8µs — lost 10 to 29 datagrams per burst of 8,192 in
// every round, and one that does nothing but read still lost some in six
// rounds of twelve; at 7 MiB no datagram was lost in any of the 24 rounds.
// The kernel grants at most net.core.rmem_max, itself 208 KiB on many
// distributions: below 7 MiB, the buffer is capped there without an error,
// and the udp-rmem check of package audit names the sysctl to raise. A
// kernel that refuses the request instead (Darwin, above
// kern.ipc.maxsockbuf) is asked for half as much until it accepts, down to
// 64 KiB.
const ReceiveBuffer = 7 << 20

// Listen opens a UDP socket on network ("udp", "udp4" or "udp6") and
// address, as [net.ListenPacket] would, applies [Configure] to it and asks
// for a receive buffer of [ReceiveBuffer]. A socket that cannot be
// configured is closed and the error returned: a caller asking for a QUIC
// socket gets one or nothing, never a silently fragmentable one — but for
// network "udp" on macOS 12 to 14, towards IPv4 peers (see the package
// documentation). [Configure] leaves the buffers alone — a socket the
// caller opened keeps the ones it was given — so a caller that opens its
// own calls SetReadBuffer itself.
func Listen(network, address string) (*net.UDPConn, error) {
	pc, err := net.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	c, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close() // nothing was configured; its close error adds nothing
		return nil, fmt.Errorf("udp: %q is not a UDP network", network)
	}
	if err := Configure(c); err != nil {
		_ = c.Close() // the configuration error is the one worth reporting
		return nil, err
	}
	if err := askReadBuffer(c.SetReadBuffer, ReceiveBuffer); err != nil {
		_ = c.Close() // the buffer's error is the one worth reporting
		return nil, fmt.Errorf("udp: %w", err)
	}
	return c, nil
}

// minReceiveBuffer is the smallest buffer askReadBuffer settles for.
const minReceiveBuffer = 64 << 10

// askReadBuffer asks set for want bytes and, refused, for half as many,
// down to minReceiveBuffer: Linux caps a request at net.core.rmem_max
// without an error, where Darwin refuses one above kern.ipc.maxsockbuf
// (ENOBUFS), and the largest buffer the kernel grants is what Listen is
// after on either. Only a kernel that refuses even minReceiveBuffer fails
// it, with that refusal.
func askReadBuffer(set func(int) error, want int) error {
	for {
		err := set(want)
		if err == nil || want <= minReceiveBuffer {
			return err
		}
		// Halved, but never below the floor, which is asked for itself:
		// from ReceiveBuffer the halvings skip 64 KiB (112 KiB, then 56).
		want = max(want/2, minReceiveBuffer)
	}
}

// Configure sets the Don't Fragment option on c and, where the platform
// has one, asks for per-flow IPv6 labels. It returns
// [errors.ErrUnsupported] (wrapped) on a platform with no DF option, and
// the setsockopt error if the platform has one and it failed.
//
// Which family's option applies follows the socket's local address: an
// IPv4 address means an AF_INET socket, anything else an AF_INET6 one. A
// dual-stack IPv6 socket (the default for network "udp" bound to an
// unspecified address) carries IPv4 peers as mapped addresses, so the IPv4
// option is also attempted on it, best-effort: platforms disagree on
// whether that is allowed, and the IPv6 option already governs the
// datagrams a mapped peer receives on Linux.
func Configure(c *net.UDPConn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return fmt.Errorf("udp: %w", err)
	}
	v6 := isIPv6Socket(c)
	var opErr error
	if err := rc.Control(func(fd uintptr) {
		opErr = configure(fd, v6)
	}); err != nil {
		return fmt.Errorf("udp: %w", err)
	}
	if opErr != nil {
		return fmt.Errorf("udp: %w", opErr)
	}
	return nil
}

// isIPv6Socket reports whether c is an AF_INET6 socket. The standard
// library reports an AF_INET socket's address as a 4-byte IP and an
// AF_INET6 socket's as 16 bytes, including "::" for the dual-stack
// default; an IPv6 socket bound to an explicit IPv4-mapped address is the
// one case this misreads, and the best-effort IPv4 attempt in [Configure]
// still covers it.
func isIPv6Socket(c *net.UDPConn) bool {
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || a == nil {
		return false
	}
	return len(a.IP) == net.IPv6len && a.IP.To4() == nil
}

// PacketInfoLen is the out-of-band buffer size [net.UDPConn.ReadMsgUDP] needs
// for the control message [EnablePacketInfo] turns on, with room to spare.
const PacketInfoLen = 128

// EnablePacketInfo asks the kernel to report, with every datagram read
// through [net.UDPConn.ReadMsgUDP], the local address it was sent to —
// which a socket bound to the unspecified address (0.0.0.0 or [::]) does
// not otherwise learn. [PacketDestination] reads that address back out of
// the out-of-band bytes, and [AppendPacketSource] builds the control
// message that makes a reply leave from it.
//
// A server on a host with several addresses needs both halves: without
// them the kernel picks a reply's source by route, the client sees an
// answer from an address it never wrote to, and to QUIC that is a
// different path (RFC 9000 §9).
//
// Linux, Darwin and Windows (IP_PKTINFO / IPV6_PKTINFO); elsewhere it
// returns [errors.ErrUnsupported] (wrapped) and changes nothing.
func EnablePacketInfo(c *net.UDPConn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return fmt.Errorf("udp: %w", err)
	}
	v6 := isIPv6Socket(c)
	var opErr error
	if err := rc.Control(func(fd uintptr) {
		opErr = enablePacketInfo(fd, v6)
	}); err != nil {
		return fmt.Errorf("udp: %w", err)
	}
	if opErr != nil {
		return fmt.Errorf("udp: %w", opErr)
	}
	return nil
}

// PacketDestination finds, in the out-of-band bytes of one datagram read
// from a socket [EnablePacketInfo] was applied to, the local address the
// datagram reached and the index of the interface it arrived on. IPv4
// traffic is reported as plain IPv4 on every system and every socket,
// AF_INET or dual-stack AF_INET6 — where Linux and macOS hand it over
// IPv4-mapped and Windows does not — and [AppendPacketSource] takes that
// form back on either socket. ok is false when oob carries no such message.
// It does not allocate.
func PacketDestination(oob []byte) (dst netip.Addr, ifindex int, ok bool) {
	return packetDestination(oob)
}

// AppendPacketSource appends to oob the control message that makes a
// datagram sent with [net.UDPConn.WriteMsgUDP] leave from src. ifindex
// pins the outgoing interface and is only needed for a link-local src;
// zero leaves the choice to routing. src should be what
// [PacketDestination] reported on the same socket: an IPv4 address for IPv4
// traffic, on an AF_INET socket or a dual-stack one, and an IPv6 address
// otherwise. Pass it as PacketDestination reported it, unmapped: Windows
// unmaps an IPv4-mapped src, Linux sends it under the IPv6 option. Where
// [EnablePacketInfo] is unsupported, oob is returned unchanged.
func AppendPacketSource(oob []byte, src netip.Addr, ifindex int) []byte {
	return appendPacketSource(oob, src, ifindex)
}

// EnableECN asks the kernel to report, with every datagram read through
// [net.UDPConn.ReadMsgUDP], the ECN field of the IP header it arrived in
// (IP_RECVTOS / IPV6_RECVTCLASS). [PacketECN] reads the field back out of
// the out-of-band bytes, and [AppendECN] builds the control message that
// marks a datagram sent with [net.UDPConn.WriteMsgUDP]. A transport that
// reads the field can report congestion marks to its peer, and one that
// sets it lets the network signal congestion without dropping (RFC 9000
// §13.4). The buffer [PacketInfoLen] sizes has room for it.
//
// Linux, Darwin and Windows; elsewhere it returns [errors.ErrUnsupported]
// (wrapped) and changes nothing.
func EnableECN(c *net.UDPConn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return fmt.Errorf("udp: %w", err)
	}
	v6 := isIPv6Socket(c)
	var opErr error
	if err := rc.Control(func(fd uintptr) {
		opErr = enableECN(fd, v6)
	}); err != nil {
		return fmt.Errorf("udp: %w", err)
	}
	if opErr != nil {
		return fmt.Errorf("udp: %w", opErr)
	}
	return nil
}

// PacketECN finds, in the out-of-band bytes of one datagram read from a
// socket [EnableECN] was applied to, the ECN field of its IP header: the
// two low bits of the TOS byte or traffic class, 0b00 Not-ECT, 0b01
// ECT(1), 0b10 ECT(0), 0b11 CE (RFC 3168 §5). ok is false when oob
// carries no such message. It does not allocate.
func PacketECN(oob []byte) (ecn uint8, ok bool) {
	return packetECN(oob)
}

// AppendECN appends to oob the control message that sets the ECN field of
// a datagram sent with [net.UDPConn.WriteMsgUDP] to ecn, one of the
// codepoints [PacketECN] documents. dst is the datagram's destination: an
// IPv4 or IPv4-mapped address gets the IPv4 option, any other the IPv6
// one, because a kernel reads the option of the family it sends through
// and Winsock refuses the other family's message outright. Winsock also
// refuses CE, the codepoint only the network sets; a transport sends
// ECT(0) or ECT(1). Where [EnableECN] is unsupported, oob is returned
// unchanged.
func AppendECN(oob []byte, ecn uint8, dst netip.Addr) []byte {
	return appendECN(oob, ecn, dst.Unmap().Is4())
}
