// Package vhost is the reverse-proxy virtual-host feed worker (requirement R3, design §2.5).
// It periodically dials the reverse-proxy feed (host:port, e.g. the reverse proxy's :818),
// reads a newline-separated list of vhost names, normalizes each to a bare label
// (stripping any configured local-zone suffix, trailing dot optional), validates it,
// and publishes the resulting set. The set feeds Snapshot.VHosts, which the resolver
// consults for the naked/www/vhost → reverse-proxy redirect.
//
// Hardening: a hard connect+read deadline, and a 64 KB TRUNCATE-AND-REJECT cap — if
// the feed returns more than the cap the whole read is rejected and the previous set
// kept, never a partially-parsed set that would silently drop redirects. Any failure
// keeps the previous set.
//
// Restarts: with persistence on (Persist), the last fetched set is saved and restored at
// startup, so a resolver that comes up before the proxy keeps redirecting instead of
// serving public answers for the proxy's names. Until the first fetch after a start
// succeeds, Run retries with a short backoff rather than waiting a full interval.
package vhost

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxBytes = 64 << 10 // 64 KB total cap (truncate-and-reject)
	defaultInterval = 5 * time.Minute
	defaultDeadline = 10 * time.Second
	defaultRetryMin = 2 * time.Second // first retry after a failed fetch before any success

	// fileSchema versions the persisted set; any other schema is ignored (cold start).
	fileSchema = 1
	// maxFile bounds how much of the persisted file is read back.
	maxFile = 4 * defaultMaxBytes
)

// label is a single DNS hostname label (lowercased): the normalized vhost form.
var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Feed fetches and publishes the vhost set.
type Feed struct {
	addr     string
	suffixes []string // local-zone suffixes to strip (lowercased, no trailing dot)
	maxBytes int64
	interval time.Duration
	deadline time.Duration
	retryMin time.Duration
	log      func(string)
	dial     func(ctx context.Context, addr string) (net.Conn, error)
	path     string // persisted set; "" = memory only

	mu      sync.Mutex
	current map[string]bool
}

// persisted is the on-disk form of the published set.
type persisted struct {
	Schema  int       `json:"schema"`
	Feed    string    `json:"feed"`
	SavedAt time.Time `json:"saved_at"`
	Names   []string  `json:"names"`
}

// New builds a Feed for addr, stripping the given local-zone suffixes. log may be nil.
func New(addr string, suffixes []string, log func(string)) *Feed {
	if log == nil {
		log = func(string) {}
	}
	norm := make([]string, 0, len(suffixes))
	for _, s := range suffixes {
		s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
		if s != "" {
			norm = append(norm, s)
		}
	}
	d := &net.Dialer{}
	return &Feed{
		addr: addr, suffixes: norm, maxBytes: defaultMaxBytes,
		interval: defaultInterval, deadline: defaultDeadline, retryMin: defaultRetryMin, log: log,
		dial:    func(ctx context.Context, a string) (net.Conn, error) { return d.DialContext(ctx, "tcp", a) },
		current: map[string]bool{},
	}
}

// Persist keeps the published set in path across restarts. Call Load before the set is
// first used; every successful fetch that changes the set saves it again.
func (f *Feed) Persist(path string) {
	f.path = path
}

// Load restores the persisted set, if any, as the current set. A missing file is a cold
// start; an unreadable file, another schema, or a file written for a different feed
// address is ignored (logged). Every name is validated again. Returns how many names were
// restored.
func (f *Feed) Load() (int, error) {
	if f.path == "" {
		return 0, nil
	}
	fh, err := os.Open(f.path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("vhost: %w", err)
	}
	defer fh.Close()
	var p persisted
	if err := json.NewDecoder(io.LimitReader(fh, maxFile)).Decode(&p); err != nil ||
		p.Schema != fileSchema {
		f.log(fmt.Sprintf("vhost: %s unreadable or old schema — starting empty", f.path))
		return 0, nil
	}
	if p.Feed != f.addr {
		f.log(fmt.Sprintf("vhost: %s was saved for feed %s, not %s — starting empty",
			f.path, p.Feed, f.addr))
		return 0, nil
	}
	set := map[string]bool{}
	for _, n := range p.Names {
		if label.MatchString(n) {
			set[n] = true
		}
	}
	f.mu.Lock()
	f.current = set
	f.mu.Unlock()
	return len(set), nil
}

// save writes set to the persistence file. Errors are logged; the in-memory set is
// unaffected and the next change retries.
func (f *Feed) save(set map[string]bool) {
	if f.path == "" {
		return
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	p := persisted{Schema: fileSchema, Feed: f.addr, SavedAt: time.Now().UTC(), Names: names}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		f.log(fmt.Sprintf("vhost: save %s: %v", f.path, err))
		return
	}
	if err := writeFileAtomic(f.path, p); err != nil {
		f.log(fmt.Sprintf("vhost: save %s: %v", f.path, err))
	}
}

// writeFileAtomic writes v as JSON to path via a temp file + fsync + rename, mode 0600,
// so a crash mid-write never leaves a torn file.
func writeFileAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-vhosts-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Current returns a copy of the most recently published set.
func (f *Feed) Current() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]bool, len(f.current))
	for k := range f.current {
		out[k] = true
	}
	return out
}

// Fetch dials the feed once and returns the normalized vhost set. It enforces the
// connect+read deadline and the truncate-and-reject byte cap.
func (f *Feed) Fetch(ctx context.Context) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, f.deadline)
	defer cancel()

	conn, err := f.dial(ctx, f.addr)
	if err != nil {
		return nil, fmt.Errorf("vhost: dial %s: %w", f.addr, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	// Read at most maxBytes+1 so we can DETECT an over-cap feed and reject the whole
	// read (never publish a partially-parsed set).
	data, err := io.ReadAll(io.LimitReader(conn, f.maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("vhost: read %s: %w", f.addr, err)
	}
	if int64(len(data)) > f.maxBytes {
		return nil, fmt.Errorf("vhost: feed exceeded %d-byte cap — rejecting whole read", f.maxBytes)
	}

	set := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		if name, ok := f.normalize(sc.Text()); ok {
			set[name] = true
		}
	}
	return set, nil
}

// normalize lowercases a feed line, strips any configured local-zone suffix (trailing
// dot optional), and validates that the result is a single hostname label. Anything
// else (apex, multi-label outside a known zone, invalid chars) is dropped.
func (f *Feed) normalize(line string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(line))
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.HasPrefix(s, "#") {
		return "", false
	}
	for _, sfx := range f.suffixes {
		if s == sfx {
			return "", false // the apex itself is not a vhost label
		}
		if strings.HasSuffix(s, "."+sfx) {
			s = strings.TrimSuffix(s, "."+sfx)
			break
		}
	}
	if !label.MatchString(s) {
		return "", false
	}
	return s, true
}

// Run fetches immediately, then on the interval, calling onChange whenever the
// published set actually changes. A failed fetch keeps the previous set (no publish).
// Until the first fetch succeeds, failures are retried after retryMin, doubling up to the
// interval: a resolver that starts before the proxy catches up within seconds.
// progress (nil-safe) is ticked each poll for the supervisor's stall-detector.
func (f *Feed) Run(ctx context.Context, onChange, progress func()) {
	if progress == nil {
		progress = func() {}
	}
	ok := f.poll(ctx, onChange)
	progress()
	retry := f.retryMin
	t := time.NewTimer(f.next(ok, retry))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !ok {
				retry = min(2*retry, f.interval)
			}
			if f.poll(ctx, onChange) {
				ok = true
			}
			progress()
			t.Reset(f.next(ok, retry))
		}
	}
}

// next is the delay before the following poll: the interval once a fetch has succeeded,
// the current retry delay (capped at the interval) before that.
func (f *Feed) next(ok bool, retry time.Duration) time.Duration {
	if ok || retry <= 0 || retry > f.interval {
		return f.interval
	}
	return retry
}

// poll fetches once and publishes a changed set. It reports whether the fetch succeeded.
func (f *Feed) poll(ctx context.Context, onChange func()) bool {
	set, err := f.Fetch(ctx)
	if err != nil {
		f.log(err.Error() + " (keeping previous vhost set)")
		return false
	}
	f.mu.Lock()
	changed := !setsEqual(f.current, set)
	if changed {
		f.current = set
	}
	f.mu.Unlock()
	if changed {
		f.save(set)
		f.log(fmt.Sprintf("vhost: published %d names", len(set)))
		if onChange != nil {
			onChange()
		}
	}
	return true
}

func setsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}
