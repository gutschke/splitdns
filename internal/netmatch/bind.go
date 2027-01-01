package netmatch

import (
	"context"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Binder opens the listening sockets for a listen set. The zero value binds like the net
// package does: an address this host does not have is an error.
type Binder struct {
	// early lets an IPv6 address be bound before the kernel accepts it.
	early bool
}

// BinderFor returns the Binder matching a listen mode as passed to SelectListenAddrs.
//
// Auto-selected IPv6 addresses are bound with IPV6_FREEBIND. The interface lists an
// address as soon as it is assigned, but until duplicate address detection finishes (one
// to two seconds, and network-online.target does not wait for it) an ordinary bind fails
// with EADDRNOTAVAIL, which at boot took the whole resolver down. With the option the
// socket exists at once and starts receiving when the address becomes usable. Retrying
// instead would delay startup, and would never succeed for an address that turned out to
// be a duplicate.
//
// Explicit addresses get no such leniency: there, EADDRNOTAVAIL usually means a typo, and
// must be reported.
func BinderFor(mode string) Binder {
	return Binder{early: mode != "explicit"}
}

// Listen opens a TCP listener on hostport, in the family ListenNetwork derives from it.
//
//nolint:contextcheck // binding is instantaneous; no request context applies
func (b Binder) Listen(hostport string) (net.Listener, error) {
	network := ListenNetwork("tcp", hostport)
	lc := b.config(network)
	return lc.Listen(context.Background(), network, hostport) //nolint:forbidigo // one-shot bind, not a worker call
}

// ListenPacket is Listen for UDP.
//
//nolint:contextcheck // as for Listen
func (b Binder) ListenPacket(hostport string) (net.PacketConn, error) {
	network := ListenNetwork("udp", hostport)
	lc := b.config(network)
	return lc.ListenPacket(context.Background(), network, hostport) //nolint:forbidigo // one-shot bind, not a worker call
}

func (b Binder) config(network string) net.ListenConfig {
	var lc net.ListenConfig
	if !b.early || !strings.HasSuffix(network, "6") {
		return lc // IPv4 has no tentative state
	}
	lc.Control = func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			// Best effort: without the option the bind still works for a settled address,
			// and reports the real problem for any other.
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1)
		})
	}
	// Go listens with MPTCP where it can, and older kernels (5.15, for one) do not
	// implement IPV6_FREEBIND on MPTCP sockets. DNS has no use for MPTCP.
	lc.SetMultipathTCP(false)
	return lc
}
