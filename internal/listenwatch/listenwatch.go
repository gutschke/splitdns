// Package listenwatch keeps the listeners of private-auto mode in step with the addresses
// this host has: it opens listeners on a local-scope address that appears while the daemon
// runs, and closes them when the address is gone.
//
// It re-reads the address list at a fixed interval rather than subscribing to netlink
// notifications. Notifications can be lost (the socket buffer overflows), so they would
// need this re-read as a fallback anyway, and a resolver does not need to answer on a new
// address within milliseconds.
package listenwatch

import (
	"context"
	"log/slog"
	"net/netip"
	"strconv"
	"time"

	"github.com/gutschke/splitdns/internal/netmatch"
)

const (
	defaultInterval = 2 * time.Second

	// settlePasses is how many passes in a row must see an address before it is bound. It
	// keeps short-lived addresses from causing work, and it gives a program that creates
	// an interface and then runs its own DNS server there (libvirt, LXC) time to bind :53
	// first. Binding at once would make that program fail.
	settlePasses = 2

	// releasePasses is how many passes in a row must miss an address before its listeners
	// are closed. A socket survives its address being removed and added back, so a brief
	// flap (a lease renewal, a restarted network manager) is best sat out. Counting passes
	// instead of time means a suspended host does not wake up to expired addresses.
	releasePasses = 5

	// closeTimeout bounds how long closing one listener may wait for its open connections.
	closeTimeout = 2 * time.Second
)

// Target is one transport that listens on every local-scope address.
type Target struct {
	Name  string // for the log
	Port  int
	Bound []string // host:port endpoints already open when the watcher is created
	Open  func(hostport string) error
	Close func(ctx context.Context, hostport string)
}

// Watcher is not safe for concurrent use; Run is its only driver.
type Watcher struct {
	targets  []Target
	changed  func()
	list     func() (addrs []netmatch.LocalAddr, complete bool, err error)
	interval time.Duration
	addrs    map[netip.Addr]*addrState
	listErr  string // last failure to list addresses, so that it is logged once
}

type addrState struct {
	ifIndex int      // see netmatch.LocalAddr; 0 until known
	seen    int      // passes that saw the address
	missed  int      // passes in a row that did not
	open    []string // per target: the endpoint as opened, "" while closed
	openErr []string // last failure per target, so that it is logged once
}

// New builds a Watcher. changed (may be nil) is called after any pass that opened or closed
// a listener.
func New(targets []Target, changed func()) *Watcher {
	w := &Watcher{
		targets: targets, changed: changed, list: netmatch.LocalScopeAddrs,
		interval: defaultInterval, addrs: map[netip.Addr]*addrState{},
	}
	for i, t := range targets {
		for _, hp := range t.Bound {
			if ap, err := netip.ParseAddrPort(hp); err == nil {
				st := w.state(ap.Addr())
				st.seen = settlePasses
				st.open[i] = hp
			}
		}
	}
	return w
}

func (w *Watcher) state(a netip.Addr) *addrState {
	st := w.addrs[a]
	if st == nil {
		st = &addrState{open: make([]string, len(w.targets)), openErr: make([]string, len(w.targets))}
		w.addrs[a] = st
	}
	return st
}

// Run follows address changes until ctx is cancelled. It is a supervisor worker.
func (w *Watcher) Run(ctx context.Context, progress func()) {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		w.pass(ctx)
		progress()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (w *Watcher) pass(ctx context.Context) {
	addrs, complete, err := w.list()
	if err != nil {
		if s := err.Error(); s != w.listErr {
			w.listErr = s
			slog.Warn("listen: cannot read the address list; keeping the current listeners", "err", err)
		}
	} else {
		w.listErr = ""
	}

	dirty := false
	present := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		present[a.Addr] = true
		st := w.state(a.Addr)
		if st.ifIndex != a.IfIndex {
			if st.ifIndex != 0 && w.closeAll(ctx, a.Addr, st) {
				slog.Info("listen: interface was recreated; reopening", "addr", a.Addr)
				dirty = true
			}
			st.ifIndex = a.IfIndex
		}
		st.missed = 0
		st.seen++
	}

	// An address absent from an incomplete list may well still exist.
	if complete {
		for a, st := range w.addrs {
			if present[a] {
				continue
			}
			st.missed++
			if st.seen >= settlePasses && st.missed < releasePasses {
				continue
			}
			if w.closeAll(ctx, a, st) {
				slog.Info("listen: address is gone; stopped listening", "addr", a)
				dirty = true
			}
			delete(w.addrs, a)
		}
	}

	for _, a := range addrs {
		if st := w.addrs[a.Addr]; st.seen >= settlePasses && w.openAll(ctx, a.Addr, st) {
			dirty = true
		}
	}
	if dirty && w.changed != nil {
		w.changed()
	}
}

// openAll opens what is not open yet on a. A failure leaves every other listener alone and
// is retried on the next pass.
func (w *Watcher) openAll(ctx context.Context, a netip.Addr, st *addrState) (opened bool) {
	var names []string
	for i, t := range w.targets {
		if st.open[i] != "" || ctx.Err() != nil {
			continue
		}
		hp := hostport(a, st.ifIndex, t.Port)
		if err := t.Open(hp); err != nil {
			if s := err.Error(); s != st.openErr[i] {
				st.openErr[i] = s
				slog.Warn("listen: cannot listen on an address; will keep trying", "transport", t.Name, "addr", hp, "err", err)
			}
			continue
		}
		st.open[i], st.openErr[i] = hp, ""
		names = append(names, t.Name)
	}
	if len(names) > 0 {
		slog.Info("listen: now listening on an additional address", "addr", a, "transports", names)
	}
	return len(names) > 0
}

func (w *Watcher) closeAll(ctx context.Context, a netip.Addr, st *addrState) (closed bool) {
	for i, t := range w.targets {
		if st.open[i] == "" {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, closeTimeout)
		t.Close(cctx, st.open[i])
		cancel()
		st.open[i] = ""
		closed = true
	}
	return closed
}

// hostport names the interface of a link-local address by index: the net package caches the
// index belonging to a name for a minute, and would bind to an interface that is gone.
func hostport(a netip.Addr, ifIndex, port int) string {
	if ifIndex != 0 {
		a = a.WithZone(strconv.Itoa(ifIndex))
	}
	return netip.AddrPortFrom(a, uint16(port)).String()
}
