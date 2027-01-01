package server

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/gutschke/splitdns/internal/model"
	"github.com/gutschke/splitdns/internal/netmatch"
)

// Stop releases exactly the sockets asked for, also when it follows Start so closely that
// the server goroutine may not have run yet.
func TestStopReleasesOneListener(t *testing.T) {
	s := New(Config{
		Access:   netmatch.Access{Allow: mustSet(t, "127.0.0.0/8")},
		Snapshot: func() *model.Snapshot { return nil },
		View:     func() *model.MDNSView { return nil },
	})
	defer s.Shutdown()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := pc.LocalAddr().String()
	pc.Close()
	_, port, _ := net.SplitHostPort(a)
	b := net.JoinHostPort("127.0.0.2", port)
	if err := s.Start([]string{b}, true, true); err != nil {
		t.Skipf("port not free: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range 50 {
		if err := s.Start([]string{a}, true, true); err != nil {
			t.Fatalf("round %d: address not released: %v", i, err)
		}
		s.Stop(ctx, a, true, false)
		if n := len(s.BoundAddrs()); n != 3 {
			t.Fatalf("after stopping UDP: %d listeners, want 3", n)
		}
		s.Stop(ctx, a, false, true)
		if n := len(s.BoundAddrs()); n != 2 {
			t.Fatalf("after stopping TCP: %d listeners, want 2", n)
		}
	}
	for _, network := range []string{"udp", "tcp"} {
		m := new(dns.Msg)
		m.SetQuestion("x.local.", dns.TypeA)
		if _, _, err := (&dns.Client{Net: network, Timeout: 2 * time.Second}).Exchange(m, b); err != nil {
			t.Errorf("%s on the remaining address: %v", network, err)
		}
	}
}
