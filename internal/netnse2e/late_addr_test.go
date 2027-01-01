package netnse2e

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	lateIf = "late0"
	late4  = "10.99.0.53"
	late6  = "fd00:99::53"
)

// eventually polls cond until it holds, and fails the test with what and the daemon's log
// if it does not within limit.
func eventually(t *testing.T, logs *syncBuffer, limit time.Duration, what string, cond func() error) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		err := cond()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v\n%s", what, err, logs)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// askAll queries host over every transport and returns the first failure.
func askAll(pool *x509.CertPool, host string) error {
	tlsCfg := &tls.Config{ServerName: "dns.example.net", RootCAs: pool}
	for _, c := range []struct{ network, port string }{{"udp", "15353"}, {"tcp", "15353"}, {"tcp-tls", "18853"}} {
		m := new(dns.Msg)
		m.SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB)
		cl := &dns.Client{Net: c.network, Timeout: time.Second, TLSConfig: tlsCfg}
		if _, _, err := cl.Exchange(m, net.JoinHostPort(host, c.port)); err != nil {
			return errors.Join(errors.New(c.network), err)
		}
	}
	if err := askDoH(pool, net.JoinHostPort(host, "18443")); err != nil {
		return errors.Join(errors.New("doh"), err)
	}
	return nil
}

// sockets lists the daemon's sockets on host, as ss prints them.
func sockets(t *testing.T, host string) string {
	t.Helper()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	out, err := exec.Command("ss", "-H", "-l", "-n", "-t", "-u", "src", host).CombinedOutput()
	if err != nil {
		t.Fatalf("ss: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// hintedAddrs returns the addresses the DDR answer directs clients to.
func hintedAddrs(t *testing.T) string {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB)
	r, _, err := (&dns.Client{Net: "tcp", Timeout: time.Second}).Exchange(m, "127.0.0.1:15353")
	if err != nil {
		t.Fatalf("SVCB query: %v", err)
	}
	var sb strings.Builder
	for _, rr := range r.Answer {
		sb.WriteString(rr.String() + "\n")
	}
	return sb.String()
}

// Addresses come and go while the daemon runs: a late DHCP lease, a VPN, a bridge. In
// private-auto mode it must serve a new local-scope address on every transport, and let go
// of one that was removed, without a restart.
func testFollowsAddressChanges(t *testing.T, bin string) {
	certFile, keyFile, pool := testCert(t, time.Now().Add(24*time.Hour))
	ipCmd(t, "link", "add", lateIf, "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", lateIf).Run() })
	ipCmd(t, "link", "set", lateIf, "up")

	// Another program already owns TCP :53 on one of the late addresses. That must cost
	// this one listener and nothing else. (It can only bind once the address exists, so the
	// address is added and removed again around the daemon's start.)
	const busy = "10.99.0.54"
	ipCmd(t, "addr", "add", busy+"/24", "dev", lateIf)
	other, err := net.Listen("tcp4", net.JoinHostPort(busy, "15353"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ipCmd(t, "addr", "del", busy+"/24", "dev", lateIf)

	logs, exited := startDaemon(t, bin, "mode=\"private-auto\"\nport=15353", certFile, keyFile)
	eventually(t, logs, 15*time.Second, "no answer on loopback", func() error { return askAll(pool, "127.0.0.1") })
	if s := sockets(t, late4); s != "" {
		t.Fatalf("test setup: already listening on %s: %s", late4, s)
	}

	ipCmd(t, "addr", "add", late4+"/24", "dev", lateIf)
	ipCmd(t, "addr", "add", busy+"/24", "dev", lateIf)
	ipCmd(t, "addr", "add", late6+"/64", "dev", lateIf)
	for _, a := range []string{late4, late6} {
		eventually(t, logs, 15*time.Second, "late address "+a, func() error { return askAll(pool, a) })
	}
	eventually(t, logs, 5*time.Second, "DDR hints after adding", func() error {
		if h := hintedAddrs(t); !strings.Contains(h, late4) || !strings.Contains(h, late6) {
			return errors.New("late addresses missing from: " + h)
		}
		if h := hintedAddrs(t); strings.Contains(h, "fe80:") {
			return errors.New("link-local address, which a client cannot use, in: " + h)
		}
		return nil
	})
	eventually(t, logs, 5*time.Second, "failed bind is logged", func() error {
		for _, l := range strings.Split(logs.String(), "\n") {
			if strings.Contains(l, busy) && strings.Contains(l, syscall.EADDRINUSE.Error()) {
				return nil
			}
		}
		return errors.New("no log line names the address and the cause")
	})
	if _, _, err := (&dns.Client{Timeout: time.Second}).Exchange(new(dns.Msg).SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB), net.JoinHostPort(busy, "15353")); err != nil {
		t.Errorf("UDP on the address whose TCP port is taken: %v", err)
	}

	// A brief flap is sat out: the sockets stay open and work again at once.
	before := logs.String()
	for _, a := range []string{late4 + "/24", late6 + "/64"} {
		ipCmd(t, "addr", "del", a, "dev", lateIf)
		ipCmd(t, "addr", "add", a, "dev", lateIf, "nodad")
	}
	for _, a := range []string{late4, late6} {
		if err := askAll(pool, a); err != nil {
			t.Errorf("%s right after a flap: %v", a, err)
		}
	}
	if d := strings.TrimPrefix(logs.String(), before); strings.Contains(d, "listen") {
		t.Errorf("a flap reopened listeners:\n%s", d)
	}

	// Recreating an interface gives it a new index. Its link-local address can read exactly
	// as before, but a socket bound through the old index is deaf.
	linkLocal := func() {
		ipCmd(t, "link", "add", "late1", "type", "dummy")
		ipCmd(t, "link", "set", "late1", "addrgenmode", "none", "up")
		ipCmd(t, "addr", "add", "fe80::53/64", "dev", "late1", "nodad")
	}
	askLL := func() error {
		ifi, err := net.InterfaceByName("late1")
		if err != nil {
			return err
		}
		// By index: the net package caches what a name stands for.
		hp := fmt.Sprintf("[fe80::53%%%d]:15353", ifi.Index)
		_, _, err = (&dns.Client{Timeout: time.Second}).Exchange(new(dns.Msg).SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB), hp)
		return err
	}
	linkLocal()
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "late1").Run() })
	eventually(t, logs, 15*time.Second, "link-local address", askLL)
	ipCmd(t, "link", "del", "late1")
	linkLocal()
	eventually(t, logs, 15*time.Second, "link-local address on the recreated interface", askLL)

	for _, a := range []string{late4, late6} { // the check below must be able to see them
		if n := strings.Count(sockets(t, a), "\n") + 1; n != 4 {
			t.Fatalf("%d sockets on %s, want 4:\n%s", n, a, sockets(t, a))
		}
	}
	ipCmd(t, "addr", "del", late4+"/24", "dev", lateIf)
	ipCmd(t, "addr", "del", late6+"/64", "dev", lateIf)
	for _, a := range []string{late4, late6} {
		eventually(t, logs, 30*time.Second, "removed address is released", func() error {
			if s := sockets(t, a); s != "" {
				return errors.New(s)
			}
			return nil
		})
	}
	eventually(t, logs, 5*time.Second, "DDR hints after removing", func() error {
		if h := hintedAddrs(t); strings.Contains(h, late4) || strings.Contains(h, late6) {
			return errors.New("removed addresses still in: " + h)
		}
		return nil
	})

	if err := askAll(pool, "127.0.0.1"); err != nil {
		t.Errorf("loopback stopped answering: %v\n%s", err, logs)
	}
	select {
	case err := <-exited:
		t.Fatalf("daemon exited: %v\n%s", err, logs)
	default:
	}
}

// explicit mode means exactly the configured addresses, whatever else appears.
func testExplicitIgnoresLateAddresses(t *testing.T, bin string) {
	ipCmd(t, "link", "add", lateIf, "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", lateIf).Run() })
	ipCmd(t, "link", "set", lateIf, "up")
	logs, _ := startDaemon(t, bin, "mode=\"explicit\"\naddresses=[\"127.0.0.1:15353\"]", "", "")
	eventually(t, logs, 15*time.Second, "no answer on loopback", func() error {
		_, _, err := (&dns.Client{Timeout: time.Second}).Exchange(new(dns.Msg).SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB), "127.0.0.1:15353")
		return err
	})
	ipCmd(t, "addr", "add", late4+"/24", "dev", lateIf)
	time.Sleep(8 * time.Second) // private-auto serves a new address within this time
	if s := sockets(t, late4); s != "" {
		t.Errorf("explicit mode picked up an address by itself: %s", s)
	}
}
