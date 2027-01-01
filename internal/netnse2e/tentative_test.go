package netnse2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/gutschke/splitdns/internal/netnstest"
)

const (
	tentIf   = "tent0"
	tentPeer = "tent1"
	tentAddr = "fd00:db8::53"
)

func ipCmd(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %v: %v: %s", args, err, out)
	}
	return string(out)
}

func isTentative(t *testing.T) bool {
	t.Helper()
	return strings.Contains(ipCmd(t, "-6", "addr", "show", "dev", tentIf, "to", tentAddr), "tentative")
}

// addTentativeAddr gives the namespace an address that stays tentative: duplicate address
// detection only starts once the link has a carrier, and a veth has none until its peer is
// up. So the state lasts as long as the test needs it, without racing a timer.
func addTentativeAddr(t *testing.T) {
	t.Helper()
	ipCmd(t, "link", "add", tentIf, "type", "veth", "peer", "name", tentPeer)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", tentIf).Run() })
	ipCmd(t, "link", "set", tentIf, "up")
	ipCmd(t, "addr", "add", tentAddr+"/64", "dev", tentIf)
	if !isTentative(t) {
		t.Fatal("test setup: address is not tentative")
	}
	// The condition under test must really be present, or the test would pass vacuously.
	l, err := net.Listen("tcp6", net.JoinHostPort(tentAddr, "0"))
	if err == nil {
		l.Close()
	}
	if !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Fatalf("test setup: plain bind on a tentative address: got %v, want EADDRNOTAVAIL", err)
	}
}

// buildDaemon compiles the real splitdnsd: whether a listen set was auto-selected is
// decided in main, so only the binary covers that wiring.
func buildDaemon(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the real binary; skipped in -short")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not found on PATH")
	}
	bin := filepath.Join(t.TempDir(), "splitdnsd")
	build := exec.Command(goBin, "build", "-mod=vendor", "-o", bin, "./cmd/splitdnsd")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// syncBuffer collects the daemon's log while the test may still read it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// startDaemon runs bin with the given [listen] body and, if certFile is set, DoT and DoH.
func startDaemon(t *testing.T, bin, listen, certFile, keyFile string) (logs *syncBuffer, exited <-chan error) {
	t.Helper()
	dir := t.TempDir()
	cfg := "[listen]\n" + listen + "\n" +
		"[upstream]\nservers=[\"127.0.0.1:1\"]\n" +
		"[zones]\nlocal=[\"example.test\"]\n" +
		"[diag]\naddr=\"127.0.0.1:18080\"\n" +
		"[ddns]\nnotify_socket=\"\"\n" + // the default path may belong to a daemon on this host
		"[cache]\ndir=\"" + dir + "\"\n"
	if certFile != "" {
		cfg += "[encrypted]\nenabled=true\nadn=\"dns.example.net\"\n" +
			"cert_file=\"" + certFile + "\"\nkey_file=\"" + keyFile + "\"\n" +
			"[encrypted.dot]\nport=18853\n[encrypted.doh]\nport=18443\n"
	}
	cfgPath := filepath.Join(dir, "splitdnsd.toml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	logs = &syncBuffer{}
	cmd := exec.Command(bin, "-config", cfgPath)
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() { done <- cmd.Wait(); close(finished) }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-finished:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-finished
		}
	})
	return logs, done
}

// All cases share one build of the binary, the slow part.
func TestDaemonListenAddresses(t *testing.T) {
	netnstest.RequireIsolated(t)
	bin := buildDaemon(t)
	t.Run("TentativeAutoAddressStarts", func(t *testing.T) { testStartsWithTentativeAddress(t, bin) })
	t.Run("WrongExplicitAddressFails", func(t *testing.T) { testExplicitWrongAddressStillFails(t, bin) })
	t.Run("AutoFollowsAddressChanges", func(t *testing.T) { testFollowsAddressChanges(t, bin) })
	t.Run("ExplicitIgnoresLateAddresses", func(t *testing.T) { testExplicitIgnoresLateAddresses(t, bin) })
}

// At boot, network-online.target can be reached while an IPv6 address is still undergoing
// duplicate address detection. The daemon must start anyway, serve the addresses that are
// ready, and serve the tentative one on every transport as soon as the kernel accepts it.
func testStartsWithTentativeAddress(t *testing.T, bin string) {
	certFile, keyFile, pool := testCert(t, time.Now().Add(24*time.Hour))
	addTentativeAddr(t)

	logs, exited := startDaemon(t, bin, "mode=\"private-auto\"\nport=15353", certFile, keyFile)

	tlsCfg := &tls.Config{ServerName: "dns.example.net", RootCAs: pool}
	ask := func(network, host, port string) error {
		m := new(dns.Msg)
		m.SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB)
		c := &dns.Client{Net: network, Timeout: time.Second, TLSConfig: tlsCfg}
		_, _, err := c.Exchange(m, net.JoinHostPort(host, port))
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	for ask("udp", "127.0.0.1", "15353") != nil {
		select {
		case err := <-exited:
			t.Fatalf("daemon exited at startup: %v\n%s", err, logs)
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("no answer on loopback\n%s", logs)
		}
	}
	if !isTentative(t) {
		t.Fatal("address left the tentative state early; the startup proved nothing")
	}

	// Give the link a carrier: detection runs and the address becomes usable.
	ipCmd(t, "link", "set", tentPeer, "up")
	deadline = time.Now().Add(15 * time.Second)
	for isTentative(t) {
		if time.Now().After(deadline) {
			t.Fatal("address never left the tentative state")
		}
		time.Sleep(50 * time.Millisecond)
	}

	for _, c := range []struct{ network, port string }{{"udp", "15353"}, {"tcp", "15353"}, {"tcp-tls", "18853"}} {
		if err := ask(c.network, tentAddr, c.port); err != nil {
			t.Errorf("%s query on the formerly tentative address: %v\n%s", c.network, err, logs)
		}
	}
	if err := askDoH(pool, net.JoinHostPort(tentAddr, "18443")); err != nil {
		t.Errorf("DoH query on the formerly tentative address: %v\n%s", err, logs)
	}
}

func askDoH(pool *x509.CertPool, hostport string) error {
	m := new(dns.Msg)
	m.SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB)
	wire, err := m.Pack()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+hostport+"/dns-query", bytes.NewReader(wire))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "dns.example.net", RootCAs: pool}}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %s", resp.Status)
	}
	return new(dns.Msg).Unpack(body)
}

// An address the operator typed in must still be refused when this host does not have it:
// a resolver silently listening on a mistyped address is worse than one that will not start.
func testExplicitWrongAddressStillFails(t *testing.T, bin string) {
	addr := "[2001:db8::bad]:15353"
	logs, exited := startDaemon(t, bin, "mode=\"explicit\"\naddresses=[\""+addr+"\"]", "", "")
	select {
	case err := <-exited:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Errorf("exit = %v, want status 2", err)
		}
		if out := logs.String(); !strings.Contains(out, addr) || !strings.Contains(out, "cannot assign requested address") {
			t.Errorf("log does not name the address and the cause:\n%s", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("daemon kept running with an address this host does not have\n%s", logs)
	}
}
