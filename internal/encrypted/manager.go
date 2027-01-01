package encrypted

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/gutschke/splitdns/internal/netmatch"
)

// Manager owns the encrypted listeners (DoT dns.Servers + DoH http.Servers). It reuses
// the daemon's *server.Server (passed as a dns.Handler) so every transport shares one
// query pipeline. It tracks its own listeners and shuts them down independently of the
// Do53 server.
type Manager struct {
	handler     dns.Handler
	reloader    *CertReloader
	log         func(string)
	readTimeout time.Duration
	idleTimeout time.Duration
	binder      netmatch.Binder

	mu  sync.Mutex
	dot []listener
	doh []listener
}

// listener is one open encrypted socket.
type listener struct {
	addr     string   // as passed to StartDoT/StartDoH
	bound    net.Addr // as bound; differs from addr with port 0
	sock     net.Listener
	shutdown func(context.Context) error
}

// NewManager builds a Manager. handler is the shared query handler (*server.Server).
func NewManager(handler dns.Handler, reloader *CertReloader, log func(string)) *Manager {
	if log == nil {
		log = func(string) {}
	}
	return &Manager{
		handler: handler, reloader: reloader, log: log,
		readTimeout: 2 * time.Second, idleTimeout: 8 * time.Second,
	}
}

// WithBinder sets how the listening sockets are opened (see netmatch.BinderFor). Without
// it, an address this host does not have yet is a bind failure. Call it before StartDoT/StartDoH.
func (m *Manager) WithBinder(b netmatch.Binder) *Manager {
	m.binder = b
	return m
}

// StartDoT binds a DNS-over-TLS listener on each address (RFC 7858). ActivateAndServe
// serves the raw listener, so we wrap it with tls.NewListener ourselves. A bind failure
// on one address is returned; the caller logs and continues (Do53 is unaffected).
func (m *Manager) StartDoT(addrs []string) error {
	tlsCfg := m.reloader.tlsConfig("dot")
	for _, addr := range addrs {
		raw, err := m.binder.Listen(addr)
		if err != nil {
			return fmt.Errorf("dot %s: %w", addr, err)
		}
		ln := tls.NewListener(raw, tlsCfg)
		srv := &dns.Server{
			Listener:    ln,
			Handler:     transportHandler{inner: m.handler, transport: "dot"},
			ReadTimeout: m.readTimeout,
			IdleTimeout: func() time.Duration { return m.idleTimeout },
		}
		m.mu.Lock()
		m.dot = append(m.dot, listener{addr: addr, bound: raw.Addr(), sock: raw, shutdown: srv.ShutdownContext})
		m.mu.Unlock()
		go func(s *dns.Server) { _ = s.ActivateAndServe() }(srv)
		m.log(fmt.Sprintf("encrypted: DoT listening on %s", raw.Addr()))
	}
	return nil
}

// StartDoH binds a DNS-over-HTTPS listener on each address (RFC 8484). Each runs its own
// hardened http.Server (separate from the diagnostics server) serving exactly `path`.
func (m *Manager) StartDoH(addrs []string, path string) error {
	if path == "" {
		path = "/dns-query"
	}
	tlsCfg := m.reloader.tlsConfig("h2", "http/1.1")
	for _, addr := range addrs {
		raw, err := m.binder.Listen(addr)
		if err != nil {
			return fmt.Errorf("doh %s: %w", addr, err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/", m.dohHandler(path)) // single route; every other path 404s
		hs := &http.Server{
			Handler:           mux,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      5 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
		}
		ln := tls.NewListener(raw, tlsCfg)
		m.mu.Lock()
		m.doh = append(m.doh, listener{addr: addr, bound: raw.Addr(), sock: raw, shutdown: func(ctx context.Context) error {
			err := hs.Shutdown(ctx)
			if err != nil {
				_ = hs.Close() // drop the connections that did not finish in time
			}
			return err
		}})
		m.mu.Unlock()
		go func(s *http.Server, l net.Listener) { _ = s.Serve(l) }(hs, ln)
		m.log(fmt.Sprintf("encrypted: DoH listening on %s%s", raw.Addr(), path))
	}
	return nil
}

// StopDoT closes the DoT listener that StartDoT opened on addr, waiting for its connections
// until ctx ends. All other listeners keep serving.
func (m *Manager) StopDoT(ctx context.Context, addr string) { m.stop(ctx, &m.dot, addr) }

// StopDoH is StopDoT for DoH.
func (m *Manager) StopDoH(ctx context.Context, addr string) { m.stop(ctx, &m.doh, addr) }

func (m *Manager) stop(ctx context.Context, lns *[]listener, addr string) {
	m.mu.Lock()
	var keep, drop []listener
	for _, l := range *lns {
		if l.addr == addr {
			drop = append(drop, l)
		} else {
			keep = append(keep, l)
		}
	}
	*lns = keep
	m.mu.Unlock()
	for _, l := range drop {
		_ = l.shutdown(ctx)
		_ = l.sock.Close() // shutdown leaves it open if the server goroutine has not started yet
	}
}

// BoundAddrs returns the encrypted listeners' bound addresses (for DDR hints / -check).
func (m *Manager) BoundAddrs() []net.Addr { return append(m.DoTAddrs(), m.DoHAddrs()...) }

// DoTAddrs / DoHAddrs return the per-transport bound addresses (for diagnostics).
func (m *Manager) DoTAddrs() []net.Addr { return m.addrs(&m.dot) }

func (m *Manager) DoHAddrs() []net.Addr { return m.addrs(&m.doh) }

func (m *Manager) addrs(lns *[]listener) []net.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]net.Addr, 0, len(*lns))
	for _, l := range *lns {
		out = append(out, l.bound)
	}
	return out
}

// Shutdown stops all encrypted listeners, bounded by ctx.
func (m *Manager) Shutdown(ctx context.Context) {
	m.mu.Lock()
	lns := append(append([]listener(nil), m.doh...), m.dot...)
	m.mu.Unlock()
	for _, l := range lns {
		_ = l.shutdown(ctx)
	}
}
