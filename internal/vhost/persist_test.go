package vhost

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestPersistRoundTrip(t *testing.T) {
	addr, stop := serve(t, "blog\nwiki\n")
	defer stop()
	path := filepath.Join(t.TempDir(), "state", "vhosts.json") // dir created on save
	f := New(addr, nil, nil)
	f.Persist(path)
	if !f.poll(context.Background(), nil) {
		t.Fatalf("poll failed")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("set not saved: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}

	g := New(addr, nil, nil)
	g.Persist(path)
	n, err := g.Load()
	if err != nil || n != 2 {
		t.Fatalf("Load = (%d, %v), want (2, nil)", n, err)
	}
	if got := g.Current(); !got["blog"] || !got["wiki"] {
		t.Errorf("restored set %v", got)
	}
}

func TestLoadMissingFileIsColdStart(t *testing.T) {
	f := New("192.0.2.1:818", nil, nil)
	f.Persist(filepath.Join(t.TempDir(), "vhosts.json"))
	if n, err := f.Load(); n != 0 || err != nil {
		t.Errorf("Load = (%d, %v), want (0, nil)", n, err)
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRejects(t *testing.T) {
	const feed = "192.0.2.1:818"
	cases := map[string]any{
		"garbage":    "not json at all",
		"old schema": persisted{Schema: fileSchema + 1, Feed: feed, Names: []string{"blog"}},
		"other feed": persisted{Schema: fileSchema, Feed: "192.0.2.2:818", Names: []string{"blog"}},
	}
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vhosts.json")
			if s, ok := v.(string); ok {
				os.WriteFile(path, []byte(s), 0o600)
			} else {
				writeJSON(t, path, v)
			}
			logged := 0
			f := New(feed, nil, func(string) { logged++ })
			f.Persist(path)
			if n, err := f.Load(); n != 0 || err != nil {
				t.Errorf("Load = (%d, %v), want (0, nil)", n, err)
			}
			if logged != 1 {
				t.Errorf("rejection must be logged once, got %d", logged)
			}
			if len(f.Current()) != 0 {
				t.Errorf("rejected file must not populate the set: %v", f.Current())
			}
		})
	}
}

func TestLoadRevalidatesNames(t *testing.T) {
	const feed = "192.0.2.1:818"
	path := filepath.Join(t.TempDir(), "vhosts.json")
	writeJSON(t, path, persisted{Schema: fileSchema, Feed: feed,
		Names: []string{"blog", "bad_underscore", "a.b", "", "UPPER", "wiki"}})
	f := New(feed, nil, nil)
	f.Persist(path)
	n, err := f.Load()
	if err != nil || n != 2 {
		t.Fatalf("Load = (%d, %v), want (2, nil); set %v", n, err, f.Current())
	}
}

func TestFailedPollKeepsRestoredSet(t *testing.T) {
	addr, stop := serve(t, "blog\nwiki\n")
	path := filepath.Join(t.TempDir(), "vhosts.json")
	f := New(addr, nil, nil)
	f.Persist(path)
	f.poll(context.Background(), nil)
	stop() // the proxy is gone, as after a reboot that starts the resolver first
	before, _ := os.ReadFile(path)

	g := New(addr, nil, func(string) {})
	g.Persist(path)
	g.Load()
	changes := 0
	if g.poll(context.Background(), func() { changes++ }) {
		t.Fatalf("poll against a dead feed must fail")
	}
	if changes != 0 || len(g.Current()) != 2 {
		t.Errorf("restored set must survive a failed poll: changes=%d set=%v", changes, g.Current())
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("a failed poll must not rewrite the file")
	}
}

func TestUnchangedSetNotRewritten(t *testing.T) {
	addr, stop := serve(t, "blog\n")
	defer stop()
	path := filepath.Join(t.TempDir(), "vhosts.json")
	f := New(addr, nil, nil)
	f.Persist(path)
	f.poll(context.Background(), nil)
	st1, _ := os.Stat(path)
	os.Chtimes(path, time.Unix(1, 0), time.Unix(1, 0))
	f.poll(context.Background(), nil)
	st2, _ := os.Stat(path)
	if st1 == nil || st2 == nil || !st2.ModTime().Equal(time.Unix(1, 0)) {
		t.Errorf("an unchanged set must not be written again")
	}
}

// flakyDial fails the first n dials, then serves body over an in-memory pipe.
type flakyDial struct {
	mu    sync.Mutex
	fails int
	calls int
	body  string
}

func (d *flakyDial) dial(ctx context.Context, addr string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	if d.calls <= d.fails {
		return nil, errors.New("no route to host")
	}
	c, s := net.Pipe()
	go func() {
		s.Write([]byte(d.body))
		s.Close()
	}()
	return c, nil
}

func (d *flakyDial) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls
}

func TestRunRetriesFastUntilFirstSuccess(t *testing.T) {
	d := &flakyDial{fails: 3, body: "blog\n"}
	f := New("192.0.2.1:818", nil, func(string) {})
	f.dial = d.dial
	f.interval = time.Hour // a regression to "wait a full interval" would hang here
	f.retryMin = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	published := make(chan struct{}, 1)
	go f.Run(ctx, func() { published <- struct{}{} }, nil)

	select {
	case <-published:
	case <-time.After(5 * time.Second):
		t.Fatalf("set not published after %d dials; startup retry not working", d.count())
	}
	if got := d.count(); got != 4 {
		t.Errorf("dials before success = %d, want 4 (3 failures + 1 success)", got)
	}
	time.Sleep(100 * time.Millisecond) // after a success, back to the (1h) interval
	if got := d.count(); got != 4 {
		t.Errorf("kept polling fast after the first success: %d dials", got)
	}
}

func TestNextDelay(t *testing.T) {
	f := New("", nil, nil)
	f.interval = time.Minute
	cases := []struct {
		ok    bool
		retry time.Duration
		want  time.Duration
	}{
		{true, time.Second, time.Minute},      // after success: the interval
		{false, time.Second, time.Second},     // before: the retry delay
		{false, 2 * time.Minute, time.Minute}, // capped at the interval
		{false, 0, time.Minute},               // retry disabled
	}
	for _, c := range cases {
		if got := f.next(c.ok, c.retry); got != c.want {
			t.Errorf("next(%v, %v) = %v, want %v", c.ok, c.retry, got, c.want)
		}
	}
}
