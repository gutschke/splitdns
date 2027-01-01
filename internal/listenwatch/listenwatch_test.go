package listenwatch

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"sort"
	"testing"

	"github.com/gutschke/splitdns/internal/netmatch"
)

// host fakes the address list and records which endpoints are open.
type host struct {
	t          *testing.T
	w          *Watcher
	addrs      []netmatch.LocalAddr
	incomplete bool
	err        error
	open       map[string]bool
	opens      int
	changes    int
	fail       map[string]error
}

func newHost(t *testing.T, bound ...string) *host {
	h := &host{t: t, open: map[string]bool{}, fail: map[string]error{}}
	target := func(name string, port int) Target {
		return Target{
			Name: name, Port: port,
			Open: func(hp string) error {
				if err := h.fail[hp]; err != nil {
					return err
				}
				if h.open[hp] {
					t.Errorf("%s opened twice", hp)
				}
				h.open[hp] = true
				h.opens++
				return nil
			},
			Close: func(_ context.Context, hp string) {
				if !h.open[hp] {
					t.Errorf("%s closed but not open", hp)
				}
				delete(h.open, hp)
			},
		}
	}
	a, b := target("udp", 53), target("dot", 853)
	a.Bound = bound
	for _, hp := range bound {
		h.open[hp] = true
	}
	h.w = New([]Target{a, b}, func() { h.changes++ })
	h.w.list = func() ([]netmatch.LocalAddr, bool, error) { return h.addrs, !h.incomplete, h.err }
	return h
}

func (h *host) set(addrs ...string) {
	h.addrs = nil
	for _, a := range addrs {
		h.addrs = append(h.addrs, netmatch.LocalAddr{Addr: netip.MustParseAddr(a)})
	}
}

func (h *host) passes(n int) {
	for range n {
		h.w.pass(context.Background())
	}
}

func (h *host) want(eps ...string) {
	h.t.Helper()
	got := []string{}
	for hp := range h.open {
		got = append(got, hp)
	}
	sort.Strings(got)
	sort.Strings(eps)
	if !reflect.DeepEqual(got, append([]string{}, eps...)) {
		h.t.Errorf("open = %v, want %v", got, eps)
	}
}

func TestNewAddressIsBoundOnceSettled(t *testing.T) {
	h := newHost(t)
	h.set("10.0.0.1")
	h.passes(settlePasses - 1)
	h.want()
	h.passes(1)
	h.want("10.0.0.1:53", "10.0.0.1:853")
	h.passes(10)
	if h.opens != 2 || h.changes != 1 {
		t.Errorf("opens=%d changes=%d, want 2 and 1", h.opens, h.changes)
	}
}

func TestShortLivedAddressIsNeverBound(t *testing.T) {
	h := newHost(t)
	for range 10 {
		h.set("10.0.0.1")
		h.passes(settlePasses - 1)
		h.set()
		h.passes(1)
	}
	if h.opens != 0 {
		t.Errorf("opens = %d, want 0", h.opens)
	}
}

func TestBriefFlapKeepsListeners(t *testing.T) {
	h := newHost(t)
	h.set("10.0.0.1")
	h.passes(settlePasses)
	for range 3 {
		h.set()
		h.passes(releasePasses - 1)
		h.set("10.0.0.1")
		h.passes(1)
	}
	h.want("10.0.0.1:53", "10.0.0.1:853")
	if h.opens != 2 || h.changes != 1 {
		t.Errorf("opens=%d changes=%d, want 2 and 1", h.opens, h.changes)
	}
	h.set()
	h.passes(releasePasses)
	h.want()
	if h.changes != 2 {
		t.Errorf("changes = %d, want 2", h.changes)
	}
}

// What was opened at startup is neither opened again nor forgotten, and a transport that
// failed then is retried.
func TestStartupListeners(t *testing.T) {
	h := newHost(t, "10.0.0.1:53", "10.0.0.2:53")
	h.set("10.0.0.1")
	h.passes(1)
	h.want("10.0.0.1:53", "10.0.0.1:853", "10.0.0.2:53")
	h.passes(releasePasses - 1)
	h.want("10.0.0.1:53", "10.0.0.1:853")
}

func TestFailureIsIsolatedAndRetried(t *testing.T) {
	h := newHost(t)
	h.fail["10.0.0.1:53"] = errors.New("address already in use")
	h.set("10.0.0.1", "10.0.0.2")
	h.passes(settlePasses + 3)
	h.want("10.0.0.1:853", "10.0.0.2:53", "10.0.0.2:853")
	delete(h.fail, "10.0.0.1:53")
	h.passes(1)
	h.want("10.0.0.1:53", "10.0.0.1:853", "10.0.0.2:53", "10.0.0.2:853")
}

// Not being able to read the addresses must not be mistaken for having none.
func TestUnreadableListReleasesNothing(t *testing.T) {
	h := newHost(t, "127.0.0.1:53")
	h.w.targets = h.w.targets[:1]
	h.incomplete, h.err = true, errors.New("no buffer space")
	h.passes(releasePasses * 3)
	h.want("127.0.0.1:53")
	h.set("10.0.0.1") // a partial list still adds
	h.passes(settlePasses)
	h.want("10.0.0.1:53", "127.0.0.1:53")
}

func TestRecreatedInterfaceReopens(t *testing.T) {
	ll := func(idx int) []netmatch.LocalAddr {
		return []netmatch.LocalAddr{{Addr: netip.MustParseAddr("fe80::1%eth0"), IfIndex: idx}}
	}
	h := newHost(t, "[fe80::1%eth0]:53")
	h.addrs = ll(7)
	h.passes(1)
	h.want("[fe80::1%eth0]:53", "[fe80::1%7]:853")
	h.addrs = ll(9)
	h.passes(1)
	h.want("[fe80::1%9]:53", "[fe80::1%9]:853")
}
